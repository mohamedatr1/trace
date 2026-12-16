"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { Download, Play, Radar, RefreshCw, ShieldAlert } from "lucide-react";
import {
  checkHealth,
  collect,
  copilotAsk,
  createInvestigation,
  createWatch,
  exportPersistedReportBlob,
  exportReportBlob,
  getAdminSettings,
  getDeploymentConfigs,
  getEgress,
  getEntity,
  getMigrateStatus,
  getOidcStatus,
  getPreflight,
  getTorStatus,
  getWorkerStatus,
  listBenchmarkRuns,
  listEvalRuns,
  listPersistedReports,
  createPersistedReport,
  adminPasswordResetLink,
  cancelJob,
  collectAsync,
  deleteEvidence,
  exportWorkspaceBlob,
  getSessions,
  getUsageSummary,
  listAgentRuns,
  listJobs,
  mfaDisable,
  mfaRegenerateRecovery,
  revokeSession,
  runBackup,
  runDrill,
  runRetention,
  uploadEvidence,
  mfaEnroll,
  mfaVerify,
  oidcLoginUrl,
  patchPersistedReport,
  listReportVersions,
  runBenchmark,
  runEval,
  runMigrations,
  runWorkerNow,
  startTor,
  startWorker,
  stopTor,
  stopWorker,
  updateAdminSettings,
  listAlerts,
  listAudit,
  listEntities,
  listEvidence,
  listSources,
  listWatches,
  patchInvestigation,
  pick,
  runMonitoring,
  searchEntities,
  type CollectResult,
  type EgressInfo,
  type EvidenceItem,
} from "@/lib/api";
import {
  confLabel,
  downloadFile,
  evExcerpt,
  evHash,
  evId,
  evInvestigation,
  evSource,
  evTimeRaw,
  fmtConf,
  fmtDate,
  prettyKey,
  shortHash,
  stringifyVal,
  trunc,
} from "@/lib/utils";
import {
  btnGhost,
  btnPrimary,
  btnSmall,
  Chip,
  EmptyState,
  ErrorBanner,
  Field,
  inputCls,
  PageHeader,
  selectCls,
  SkeletonRows,
  Spinner,
  StatusDot,
} from "./ui";
import { timelineRows } from "./TimelinePanel";

export interface OpenNode {
  id: string;
  label: string;
  type: string;
  confidence: number | null;
  meta?: Record<string, any>;
}

function errMsg(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

function statusTone(s: any): "neutral" | "blue" | "olive" | "red" | "green" {
  const v = String(s ?? "").toLowerCase();
  if (["active", "ok", "healthy", "success", "completed", "complete", "running", "operational"].some((x) => v.includes(x)))
    return "green";
  if (["paused", "pending", "queued", "draft", "blocked"].some((x) => v.includes(x))) return "olive";
  if (["fail", "error", "cancel", "down", "unhealthy"].some((x) => v.includes(x))) return "red";
  return "neutral";
}

function StatCard({
  label,
  value,
  sub,
  loading,
}: {
  label: string;
  value: string | number | null;
  sub?: string;
  loading?: boolean;
}) {
  return (
    <div className="border border-[#262626] bg-[#121212] px-3.5 py-3">
      <p className="micro-label">{label}</p>
      <p className="tnum mt-1.5 text-2xl font-semibold leading-none text-white">
        {loading ? "…" : value === null || value === undefined ? "—" : value}
      </p>
      {sub ? <p className="mt-1.5 text-[11px] text-[#9A978E]">{sub}</p> : null}
    </div>
  );
}

export function CollectResults({ result }: { result: CollectResult }) {
  const sources = result.sources ?? [];
  return (
    <div className="mt-3 border border-[#262626] bg-[#101010]">
      <p className="border-b border-[#222222] px-3 py-2 text-xs text-[#B8B5AC]">
        Run <span className="tnum text-[#EDEDE8]">{result.run_id ?? "—"}</span> ·{" "}
        <span className="tnum">{result.evidence_ids?.length ?? 0}</span> evidence stored ·{" "}
        <span className="tnum">{result.entities?.length ?? 0}</span> entities returned ·{" "}
        <span className="tnum">{result.relationships?.length ?? 0}</span> relationships returned
      </p>
      {sources.length === 0 ? (
        <p className="px-3 py-2.5 text-xs text-[#9A978E]">
          The collect response did not include a per-source breakdown.
        </p>
      ) : (
        <table className="w-full border-collapse text-xs">
          <thead>
            <tr className="border-b border-[#222222] text-left text-[#9A978E]">
              <th className="px-3 py-1.5 font-medium">Source</th>
              <th className="px-3 py-1.5 font-medium">Status</th>
              <th className="px-3 py-1.5 font-medium">Records</th>
              <th className="px-3 py-1.5 font-medium">Error</th>
            </tr>
          </thead>
          <tbody>
            {sources.map((s, i) => (
              <tr key={`${s.source_id}-${i}`} className="border-b border-[#1C1C1C] last:border-0">
                <td className="px-3 py-1.5 text-[#EDEDE8]">{s.source_id}</td>
                <td className="px-3 py-1.5">
                  <Chip tone={statusTone(s.status)}>{s.status || "—"}</Chip>
                </td>
                <td className="tnum px-3 py-1.5 text-[#B8B5AC]">{s.records ?? "—"}</td>
                <td className="max-w-[260px] truncate px-3 py-1.5 text-[#E5A49D]" title={s.error ?? ""}>
                  {s.error ? friendlyNetError(s.error) : "—"}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

function AttrMini({ obj, exclude = [] }: { obj: any; exclude?: string[] }) {
  if (!obj || typeof obj !== "object") return null;
  const rows = Object.entries(obj).filter(
    ([k, v]) =>
      !exclude.includes(k) &&
      v !== undefined &&
      v !== null &&
      v !== "" &&
      !(typeof v === "object" && Object.keys(v as any).length === 0)
  );
  if (!rows.length) return null;
  return (
    <table className="w-full border-collapse text-xs">
      <tbody>
        {rows.slice(0, 14).map(([k, v]) => {
          const disp =
            typeof v === "string" && /(_at$|_on$|seen|date)/i.test(k) && !isNaN(Date.parse(v))
              ? fmtDate(v)
              : stringifyVal(v);
          return (
            <tr key={k} className="border-b border-[#1E1E1E] last:border-0">
              <td className="w-[36%] py-1 pr-2 align-top text-[#9A978E]">{prettyKey(k)}</td>
              <td className="break-words py-1 align-top text-[#EDEDE8]">{disp}</td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}

/** Map raw socket/OS error strings to operator-friendly text. */
function friendlyNetError(raw: unknown): string {
  const s = String(raw ?? "");
  if (/10061|actively refused|connection refused/i.test(s)) {
    return "Could not reach Tor (connection refused) — start Tor to enable .onion monitoring.";
  }
  if (/timed out|timeout/i.test(s)) {
    return "Request timed out — the service did not answer in time.";
  }
  return s.replace(/^\[WinError \d+\]\s*/, "").slice(0, 180);
}

const ENTITY_TYPES = [
  "",
  "organization",
  "person",
  "domain",
  "hostname",
  "ip",
  "url",
  "certificate",
  "vulnerability",
  "document",
  "event",
  "evidence",
];

/* ============================== Overview ============================== */

/* ---------- IP concealment / egress posture (live /api/v1/egress) ---------- */

export function EgressPanel() {
  const [info, setInfo] = useState<EgressInfo | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const load = useCallback(async (refresh: boolean) => {
    setBusy(true);
    try {
      setInfo(await getEgress(refresh));
      setError("");
    } catch (e) {
      setError(errMsg(e));
    } finally {
      setBusy(false);
    }
  }, []);
  useEffect(() => {
    void load(false);
  }, [load]);
  const clearnet = info?.clearnet;
  const tor = info?.tor;
  return (
    <section aria-label="IP concealment status" className="border border-[#262626] bg-[#121212] px-4 py-3">
      <div className="flex flex-wrap items-center gap-2">
        <h3 className="text-sm font-medium text-white">IP concealment</h3>
        <span className="text-[11px] text-[#6E6B63]">operator exit IP, verified live via the API</span>
        <button type="button" onClick={() => void load(true)} disabled={busy} className={`${btnSmall} ml-auto`} aria-label="Re-check egress IPs">
          <RefreshCw size={13} aria-hidden /> {busy ? "Checking…" : "Re-check"}
        </button>
      </div>
      {error ? (
        <p role="alert" className="mt-2 text-xs text-[#E5A49D]">Egress check failed: {error}</p>
      ) : !info ? (
        <p className="mt-2 text-xs text-[#9A978E]">Checking exit IPs…</p>
      ) : (
        <div className="mt-3 grid gap-3 sm:grid-cols-2">
          <div className="border border-[#222222] bg-[#101010] px-3 py-2.5">
            <p className="micro-label">Clearnet collectors</p>
            {clearnet?.mode === "proxy" ? (
              <p className="mt-1.5 text-xs"><Chip tone="green">PROXY</Chip>{" "}
                <span className="tnum text-[#EDEDE8]">{clearnet.exit_ip ?? "—"}</span></p>
            ) : (
              <p className="mt-1.5 text-xs"><Chip tone="olive">DIRECT</Chip>{" "}
                <span className="tnum text-[#EDEDE8]">{clearnet?.exit_ip ?? "—"}</span></p>
            )}
            <p className="mt-1 text-[11px] leading-snug text-[#9A978E]">
              {clearnet?.mode === "proxy"
                ? "Targets see the proxy exit IP, not your address."
                : "Targets can see this IP. Set TRACE_PROXY_URL on the API to route collectors through a proxy."}
              {clearnet?.error ? <> <span className="text-[#E5A49D]">{friendlyNetError(clearnet.error)}</span></> : null}
            </p>
          </div>
          <div className="border border-[#222222] bg-[#101010] px-3 py-2.5">
            <p className="micro-label">Dark web (Tor)</p>
            {tor?.reachable && tor?.is_tor ? (
              <p className="mt-1.5 text-xs"><Chip tone="green">TOR ACTIVE</Chip>{" "}
                <span className="tnum text-[#EDEDE8]">{tor.exit_ip ?? "—"}</span></p>
            ) : tor?.reachable ? (
              <p className="mt-1.5 text-xs"><Chip tone="olive">REACHABLE</Chip>{" "}
                <span className="tnum text-[#EDEDE8]">{tor.exit_ip ?? "—"}</span>{" "}
                <span className="text-[#9A978E]">(not confirmed as Tor)</span></p>
            ) : (
              <p className="mt-1.5 text-xs"><Chip tone="red">TOR UNREACHABLE</Chip></p>
            )}
            <p className="mt-1 text-[11px] leading-snug text-[#9A978E]">
              {tor?.reachable
                ? ".onion collection runs only through Tor — your IP never touches onion services directly."
                : "Open Control Center → Start Tor to enable .onion monitoring (no terminal needed)."}
              {tor?.error ? <> <span className="text-[#E5A49D]">{friendlyNetError(tor.error)}</span></> : null}
            </p>
          </div>
        </div>
      )}
    </section>
  );
}

export function OverviewView({
  workspaceId,
  workspaces,
  onWorkspaceChange,
  onCreateWorkspace,
  investigations,
  investigationId,
  onInvestigationChange,
  onCollected,
  onOpenGraph,
  simpleGuide = false,
}: {
  workspaceId: string | null;
  workspaces: any[];
  onWorkspaceChange: (id: string) => void;
  onCreateWorkspace: (name: string) => Promise<void>;
  investigations: any[];
  investigationId: string | null;
  onInvestigationChange: (id: string | null) => void;
  onCollected: (msg: string) => void;
  onOpenGraph: () => void;
  simpleGuide?: boolean;
}) {
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [nonce, setNonce] = useState(0);
  const [counts, setCounts] = useState<{ entities: number | null; evidence: number | null; alerts: number | null; sourcesOk: number | null; sourcesTotal: number | null }>({
    entities: null,
    evidence: null,
    alerts: null,
    sourcesOk: null,
    sourcesTotal: null,
  });
  const [recent, setRecent] = useState<EvidenceItem[]>([]);
  const [health, setHealth] = useState<{ ok: boolean; detail?: string } | null>(null);

  const [wsName, setWsName] = useState("");
  const [wsBusy, setWsBusy] = useState(false);
  const [wsErr, setWsErr] = useState("");

  const [target, setTarget] = useState("");
  const [collectBusy, setCollectBusy] = useState(false);
  const [collectErr, setCollectErr] = useState("");
  const [collectResult, setCollectResult] = useState<CollectResult | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    const errs: string[] = [];
    try {
      const h = await checkHealth();
      setHealth(h);
      if (!h.ok) errs.push(`API health check failed (${h.detail ?? "unreachable"}). Counts below may be unavailable.`);
    } catch {
      setHealth({ ok: false });
    }
    const sourcesP = listSources()
      .then((src) => {
        const ok = src.filter((s: any) =>
          ["active", "ok", "healthy", "success", "operational", "ready"].includes(String(s.status ?? s.state ?? "").toLowerCase())
        ).length;
        setCounts((c) => ({ ...c, sourcesTotal: src.length, sourcesOk: src.length ? ok : null }));
      })
      .catch((e) => errs.push(`Sources: ${errMsg(e)}`));

    if (!workspaceId) {
      await sourcesP;
      setRecent([]);
      setCounts((c) => ({ ...c, entities: null, evidence: null, alerts: null }));
      if (errs.length) setError(errs.join(" "));
      setLoading(false);
      return;
    }
    const [entR, evR, alR] = await Promise.allSettled([
      listEntities({ workspace_id: workspaceId, limit: 500 }),
      listEvidence({ workspace_id: workspaceId, limit: 500 }),
      listAlerts(workspaceId),
    ]);
    if (entR.status === "fulfilled")
      setCounts((c) => ({ ...c, entities: entR.value.total ?? entR.value.list.length }));
    else errs.push(`Entities: ${errMsg(entR.reason)}`);
    if (evR.status === "fulfilled") {
      setCounts((c) => ({ ...c, evidence: evR.value.length }));
      const sorted = [...evR.value].sort((a, b) => {
        const ta = new Date(evTimeRaw(a) ?? 0).getTime();
        const tb = new Date(evTimeRaw(b) ?? 0).getTime();
        return tb - ta;
      });
      setRecent(sorted.slice(0, 8));
    } else errs.push(`Evidence: ${errMsg(evR.reason)}`);
    if (alR.status === "fulfilled") setCounts((c) => ({ ...c, alerts: alR.value.length }));
    else errs.push(`Alerts: ${errMsg(alR.reason)}`);
    await sourcesP;
    if (errs.length) setError(errs.join(" · "));
    setLoading(false);
  }, [workspaceId]);

  useEffect(() => {
    load();
  }, [load, nonce]);

  async function submitWorkspace(e: React.FormEvent) {
    e.preventDefault();
    if (!wsName.trim()) return;
    setWsBusy(true);
    setWsErr("");
    try {
      await onCreateWorkspace(wsName.trim());
      setWsName("");
    } catch (err) {
      setWsErr(errMsg(err));
    } finally {
      setWsBusy(false);
    }
  }

  async function submitCollect(e: React.FormEvent) {
    e.preventDefault();
    if (!workspaceId || !target.trim()) return;
    setCollectBusy(true);
    setCollectErr("");
    setCollectResult(null);
    try {
      const r = await collect({
        workspace_id: workspaceId,
        investigation_id: investigationId,
        target: target.trim(),
      });
      setCollectResult(r);
      onCollected(
        `Collection finished for “${target.trim()}” — run ${r.run_id ?? "—"}, ${r.evidence_ids?.length ?? 0} evidence items stored.`
      );
      setNonce((v) => v + 1);
    } catch (err) {
      setCollectErr(errMsg(err));
    } finally {
      setCollectBusy(false);
    }
  }

  return (
    <div className="mx-auto w-full max-w-6xl px-4 py-5 lg:px-6">
      <PageHeader
        title="Overview"
        description="Workspace posture at a glance. Every number below comes from the live API — nothing is sampled or mocked."
      >
        <StatusDot ok={health === null ? null : health.ok} label={health === null ? "API …" : health.ok ? "API healthy" : "API unreachable"} />
        <button type="button" onClick={() => setNonce((v) => v + 1)} className={btnGhost} aria-label="Refresh overview">
          <RefreshCw size={14} aria-hidden /> Refresh
        </button>
      </PageHeader>

      <ErrorBanner message={error} onRetry={() => setNonce((v) => v + 1)} />

      {simpleGuide ? (
        <section aria-label="Getting started" className="mb-5 border border-[#1E3E57] bg-[#0E1D29] p-4">
          <h3 className="text-sm font-medium text-white">New here? Three steps:</h3>
          <ol className="mt-2 list-decimal space-y-1 pl-5 text-xs leading-relaxed text-[#BFE1FA]">
            <li><b>Type a name below</b> — a company, a person, a domain, an IP — and press <b>Collect</b>. TRACE researches it across infrastructure, archives, code and the live web.</li>
            <li><b>Open the Graph</b> to see how everything connects (switch to <b>Geospatial</b> for the world map).</li>
            <li><b>Ask the AI Analyst</b> anything about what was found — answers cite the evidence.</li>
          </ol>
          <p className="mt-2 text-[11px] text-[#7FB3D9]">Prefer the full console? Use the <b>Expert mode</b> button at the top-right.</p>
        </section>
      ) : null}

      <div className="mb-5 grid grid-cols-2 gap-3 xl:grid-cols-5">
        <StatCard label="Entities" value={counts.entities} sub={workspaceId ? "in this workspace" : "needs a workspace"} loading={loading} />
        <StatCard label="Evidence items" value={counts.evidence} sub="collected & stored" loading={loading} />
        <StatCard label="Investigations" value={investigations.length} sub={workspaceId ? "in this workspace" : "needs a workspace"} loading={loading} />
        <StatCard label="Open alerts" value={counts.alerts} sub="from monitoring" loading={loading} />
        <StatCard
          label="Sources ready"
          value={counts.sourcesTotal === null ? null : `${counts.sourcesOk ?? 0} / ${counts.sourcesTotal}`}
          sub="registered collectors"
          loading={loading}
        />
      </div>

      <div className="mb-5">
        <EgressPanel />
      </div>

      <div className="grid gap-4 lg:grid-cols-5">
        <section aria-label="Workspace" className="border border-[#262626] bg-[#121212] p-4 lg:col-span-2">
          <h3 className="text-sm font-medium text-white">Workspace</h3>
          <p className="mt-1 text-xs text-[#9A978E]">All data shown in TRACE is scoped to the active workspace.</p>
          <label htmlFor="ov-ws" className="micro-label mt-4 block">
            Active workspace
          </label>
          <select
            id="ov-ws"
            value={workspaceId ?? ""}
            onChange={(e) => onWorkspaceChange(e.target.value)}
            className={`${selectCls} mt-1.5 w-full`}
          >
            <option value="">Select a workspace…</option>
            {workspaces.map((w: any) => (
              <option key={String(w.id)} value={String(w.id)}>
                {String(w.name ?? w.id)}
              </option>
            ))}
          </select>

          <form onSubmit={submitWorkspace} className="mt-4 border-t border-[#222222] pt-4">
            <label htmlFor="ov-ws-name" className="micro-label block">
              New workspace
            </label>
            <div className="mt-1.5 flex gap-2">
              <input
                id="ov-ws-name"
                value={wsName}
                onChange={(e) => setWsName(e.target.value)}
                placeholder="e.g. Acme threat surface"
                className={inputCls}
              />
              <button type="submit" disabled={wsBusy || !wsName.trim()} className={btnPrimary}>
                {wsBusy ? "Creating…" : "Create"}
              </button>
            </div>
            {wsErr ? <p role="alert" className="mt-2 text-xs text-[#E5A49D]">{wsErr}</p> : null}
          </form>

          <label htmlFor="ov-inv" className="micro-label mt-5 block">
            Active investigation (graph & collection context)
          </label>
          <select
            id="ov-inv"
            value={investigationId ?? ""}
            onChange={(e) => onInvestigationChange(e.target.value || null)}
            disabled={!workspaceId}
            className={`${selectCls} mt-1.5 w-full disabled:opacity-40`}
          >
            <option value="">Workspace-wide (no investigation)</option>
            {investigations.map((inv: any) => (
              <option key={String(inv.id)} value={String(inv.id)}>
                {String(inv.title ?? inv.name ?? inv.id)}
              </option>
            ))}
          </select>
        </section>

        <section aria-label="Collect" className="border border-[#262626] bg-[#121212] p-4 lg:col-span-3">
          <h3 className="text-sm font-medium text-white">Collect on a target</h3>
          <p className="mt-1 text-xs text-[#9A978E]">
            Runs every enabled source against the target and stores whatever evidence comes back.
            Accepts domains, IPs, URLs, CVEs, emails, <span className="tnum text-[#B8B5AC]">.onion</span> addresses —
            and free text: type a <b className="text-[#EDEDE8]">company name, person, keyword or phrase</b> and
            TRACE researches it across web search, Wikidata, SEC EDGAR, GitHub and candidate domains,
            aggregating everything into one evidence-backed graph.
          </p>
          <form onSubmit={submitCollect} className="mt-3 flex flex-col gap-2 sm:flex-row">
            <label htmlFor="ov-target" className="sr-only">
              Collection target
            </label>
            <input
              id="ov-target"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              placeholder="example.com, a company name, IP, URL, CVE or .onion"
              disabled={!workspaceId}
              className={`${inputCls} flex-1 disabled:opacity-40`}
            />
            <button type="submit" disabled={collectBusy || !workspaceId || !target.trim()} className={btnPrimary}>
              <Radar size={15} aria-hidden /> {collectBusy ? "Collecting…" : "Collect"}
            </button>
          </form>
          {simpleGuide ? (
            <div className="mt-2 flex flex-wrap items-center gap-1.5">
              <span className="text-[11px] text-[#6E6B63]">Try:</span>
              {["example.com", "Media Smart", "CVE-2024-3094", "@torvalds", "+14155552671"].map((ex) => (
                <button
                  key={ex}
                  type="button"
                  className={btnSmall}
                  onClick={() => setTarget(ex)}
                >
                  {ex}
                </button>
              ))}
            </div>
          ) : null}
          {!workspaceId ? <p className="mt-2 text-[11px] text-[#D8C77E]">Create or select a workspace above to enable collection.</p> : null}
          {collectErr ? (
            <p role="alert" className="mt-2 text-xs text-[#E5A49D]">
              {collectErr}
            </p>
          ) : null}
          {collectResult ? <CollectResults result={collectResult} /> : null}
          <button type="button" onClick={onOpenGraph} className={`${btnSmall} mt-3`}>
            Open graph →
          </button>
        </section>
      </div>

      <section aria-label="Recent evidence" className="mt-4 border border-[#262626] bg-[#121212]">
        <div className="flex items-center justify-between border-b border-[#222222] px-4 py-2.5">
          <h3 className="text-sm font-medium text-white">Recent evidence</h3>
          <span className="text-[11px] text-[#9A978E]">Newest first, from the API</span>
        </div>
        {loading && recent.length === 0 ? (
          <div className="p-4">
            <SkeletonRows rows={4} />
          </div>
        ) : recent.length === 0 ? (
          <p className="px-4 py-6 text-xs text-[#9A978E]">
            Nothing collected yet in this workspace. Use the collect box above — for example{" "}
            <span className="tnum text-[#B8B5AC]">example.com</span> — to bring in the first evidence.
          </p>
        ) : (
          <ul className="divide-y divide-[#1C1C1C]">
            {recent.map((ev, i) => (
              <li key={evId(ev) || i} className="flex flex-wrap items-baseline gap-x-3 px-4 py-2.5 text-xs">
                <span className="font-medium text-[#EDEDE8]">{evSource(ev)}</span>
                <span className="min-w-0 flex-1 truncate text-[#9A978E]" title={evExcerpt(ev)}>
                  {trunc(evExcerpt(ev) || "—", 90)}
                </span>
                <span className="tnum text-[#6E6B63]">{fmtDate(evTimeRaw(ev))}</span>
                <span className="tnum text-[#6E6B63]">#{shortHash(evHash(ev) || evId(ev), 8)}</span>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}

/* ============================== Search ============================== */

export function SearchView({
  workspaceId,
  investigationId,
  onOpenInGraph,
  onGoOverview,
}: {
  workspaceId: string | null;
  investigationId: string | null;
  onOpenInGraph: (n: OpenNode) => void;
  onGoOverview: () => void;
}) {
  const [q, setQ] = useState("");
  const [entityType, setEntityType] = useState("");
  const [results, setResults] = useState<any[] | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [selected, setSelected] = useState<any | null>(null);
  const [detail, setDetail] = useState<any | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [collectMsg, setCollectMsg] = useState("");

  async function runSearch(e?: React.FormEvent) {
    e?.preventDefault();
    if (!q.trim()) return;
    setLoading(true);
    setError("");
    try {
      const r = await searchEntities({
        q: q.trim(),
        workspace_id: workspaceId,
        entity_type: entityType || null,
        limit: 50,
      });
      setResults(r);
    } catch (err) {
      setError(errMsg(err));
      setResults([]);
    } finally {
      setLoading(false);
    }
  }

  async function pickResult(r: any) {
    setSelected(r);
    setDetail(null);
    setCollectMsg("");
    const id = String(pick(r, ["id", "entity_id"]) ?? "");
    if (!id) return;
    setDetailLoading(true);
    try {
      setDetail(await getEntity(id));
    } catch {
      setDetail(null);
    } finally {
      setDetailLoading(false);
    }
  }

  function toOpenNode(r: any): OpenNode {
    return {
      id: String(pick(r, ["id", "entity_id"]) ?? ""),
      label: String(pick(r, ["label", "name", "title"]) ?? pick(r, ["id", "entity_id"]) ?? "Unknown"),
      type: String(pick(r, ["type", "entity_type"]) ?? "entity"),
      confidence: typeof r.confidence === "number" ? r.confidence : null,
      meta: r.meta && typeof r.meta === "object" ? r.meta : {},
    };
  }

  return (
    <div className="mx-auto w-full max-w-6xl px-4 py-5 lg:px-6">
      <PageHeader title="Search" description="Full-text entity search across the workspace, with the source context the API returns for each hit." />
      <ErrorBanner message={error} onRetry={() => runSearch()} />
      {!workspaceId ? (
        <EmptyState
          title="Select a workspace to search"
          hint="Search is scoped to a workspace. Create one in Overview, then come back."
          action={<button type="button" onClick={onGoOverview} className={btnPrimary}>Go to Overview</button>}
        />
      ) : (
        <>
          <form onSubmit={runSearch} className="flex flex-col gap-2 sm:flex-row">
            <label htmlFor="search-q" className="sr-only">Search query</label>
            <input
              id="search-q"
              value={q}
              onChange={(e) => setQ(e.target.value)}
              placeholder="Search entities — try a name, domain, IP…"
              className={`${inputCls} flex-1`}
            />
            <label htmlFor="search-type" className="sr-only">Entity type filter</label>
            <select id="search-type" value={entityType} onChange={(e) => setEntityType(e.target.value)} className={selectCls}>
              {ENTITY_TYPES.map((t) => (
                <option key={t || "all"} value={t}>
                  {t ? t : "All types"}
                </option>
              ))}
            </select>
            <button type="submit" disabled={loading || !q.trim()} className={btnPrimary}>
              Search
            </button>
          </form>

          {loading ? (
            <div className="mt-4">
              <Spinner label="Searching…" />
            </div>
          ) : null}

          <div className="mt-4 grid gap-4 lg:grid-cols-5">
            <div className="lg:col-span-3">
              {results === null && !loading ? (
                <EmptyState title="No search yet" hint="Enter a query above. Results show why each entity matched, when the API provides that context." />
              ) : results !== null && results.length === 0 && !loading ? (
                <EmptyState
                  title="No matches"
                  hint="Try a broader term, clear the type filter, or collect this target first so it exists in the workspace graph."
                  action={
                    q.trim() ? (
                      <button
                        type="button"
                        disabled={!workspaceId}
                        onClick={async () => {
                          try {
                            const r = await collect({ workspace_id: workspaceId!, investigation_id: investigationId, target: q.trim() });
                            setCollectMsg(`Collected “${q.trim()}” — run ${r.run_id ?? "—"}, ${r.evidence_ids?.length ?? 0} evidence items. Search again to see new entities.`);
                          } catch (e) {
                            setError(errMsg(e));
                          }
                        }}
                        className={btnPrimary}
                      >
                        Collect “{trunc(q.trim(), 24)}” instead
                      </button>
                    ) : undefined
                  }
                />
              ) : (
                <ul className="divide-y divide-[#1E1E1E] border border-[#262626] bg-[#121212]">
                  {(results ?? []).map((r: any, i: number) => {
                    const why = pick(r, ["why", "match_reason", "reason", "snippet", "excerpt"]);
                    const src = pick(r, ["source", "source_id", "provider"]);
                    const when = pick(r, ["collected_at", "first_seen", "created_at", "timestamp"]);
                    const isSel = selected === r;
                    return (
                      <li key={String(pick(r, ["id", "entity_id"]) ?? i)}>
                        <button
                          type="button"
                          onClick={() => pickResult(r)}
                          aria-pressed={isSel}
                          className={`flex w-full flex-wrap items-center gap-x-3 gap-y-1 px-3.5 py-2.5 text-left hover:bg-[#161616] ${isSel ? "bg-[#101823]" : ""}`}
                        >
                          <span className="text-sm font-medium text-white">{String(pick(r, ["label", "name", "title", "display_value", "normalized_value"]) ?? pick(r, ["id", "entity_id"]) ?? "Unknown")}</span>
                          <Chip tone="blue">{String(pick(r, ["type", "entity_type", "kind"]) ?? "entity")}</Chip>
                          {typeof r.confidence === "number" ? <span className="tnum text-[11px] text-[#9A978E]">{fmtConf(r.confidence)}</span> : typeof r.score === "number" ? <span className="tnum text-[11px] text-[#9A978E]">{Math.round(r.score)}% match</span> : null}
                          {src ? <span className="text-[11px] text-[#9A978E]">via {String(src)}</span> : null}
                          {when ? <span className="tnum text-[11px] text-[#6E6B63]">{fmtDate(when)}</span> : null}
                          {why ? <span className="w-full truncate text-[11px] text-[#9A978E]" title={String(why)}>{String(why)}</span> : null}
                        </button>
                      </li>
                    );
                  })}
                </ul>
              )}
              {collectMsg ? <p role="status" className="mt-3 text-xs text-[#96C9AE]">{collectMsg}</p> : null}
            </div>

            <div className="lg:col-span-2">
              {selected ? (
                <section aria-label="Selected result" className="border border-[#262626] bg-[#121212] p-4">
                  <p className="micro-label">Result</p>
                  <h3 className="mt-1 break-words text-base font-semibold text-white">
                    {String(pick(selected, ["label", "name", "title"]) ?? selected.id)}
                  </h3>
                  <div className="mt-2 flex flex-wrap gap-1.5">
                    <Chip tone="blue">{String(pick(selected, ["type", "entity_type"]) ?? "entity")}</Chip>
                    {typeof selected.confidence === "number" ? <Chip>{fmtConf(selected.confidence)} confidence</Chip> : null}
                  </div>
                  <div className="mt-3">
                    {detailLoading ? (
                      <Spinner label="Loading entity detail…" />
                    ) : detail ? (
                      <AttrMini obj={detail} exclude={["id", "label", "name", "type", "entity_type", "relationships", "evidence"]} />
                    ) : (
                      <AttrMini obj={selected.meta ?? selected} exclude={["id", "label", "name", "type", "entity_type", "confidence"]} />
                    )}
                  </div>
                  <div className="mt-4 flex flex-wrap gap-2">
                    <button type="button" onClick={() => onOpenInGraph(toOpenNode(detail ?? selected))} className={btnPrimary}>
                      Open in graph
                    </button>
                  </div>
                  <p className="mt-2 text-[11px] text-[#6E6B63]">
                    Opens the graph with this entity selected. If it is outside the current graph slice, the details panel still loads it.
                  </p>
                </section>
              ) : (
                <EmptyState title="Pick a result" hint="Select a hit to inspect its attributes before opening it in the graph." />
              )}
            </div>
          </div>
        </>
      )}
    </div>
  );
}

/* ============================== Investigations ============================== */

export function InvestigationsView({
  workspaceId,
  investigations,
  loading,
  error,
  onRefresh,
  activeId,
  onSelectActive,
  onOpenInGraph,
  onGoOverview,
}: {
  workspaceId: string | null;
  investigations: any[];
  loading: boolean;
  error: string;
  onRefresh: () => void;
  activeId: string | null;
  onSelectActive: (id: string | null) => void;
  onOpenInGraph: (id: string) => void;
  onGoOverview: () => void;
}) {
  const [title, setTitle] = useState("");
  const [scope, setScope] = useState("");
  const [targetsText, setTargetsText] = useState("");
  const [busy, setBusy] = useState(false);
  const [formErr, setFormErr] = useState("");
  const [actionErr, setActionErr] = useState("");
  const [actionBusy, setActionBusy] = useState("");

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    if (!workspaceId || !title.trim()) return;
    setBusy(true);
    setFormErr("");
    try {
      const targets = targetsText
        .split(/[\n,]+/)
        .map((t) => t.trim())
        .filter(Boolean);
      const created: any = await createInvestigation({
        workspace_id: workspaceId,
        title: title.trim(),
        scope: scope.trim() || undefined,
        targets,
      });
      setTitle("");
      setScope("");
      setTargetsText("");
      onRefresh();
      const newId = String(created?.id ?? "");
      if (newId) onSelectActive(newId);
    } catch (err) {
      setFormErr(errMsg(err));
    } finally {
      setBusy(false);
    }
  }

  async function setStatus(inv: any, status: string) {
    setActionBusy(String(inv.id));
    setActionErr("");
    try {
      await patchInvestigation(String(inv.id), { status });
      onRefresh();
    } catch (err) {
      setActionErr(errMsg(err));
    } finally {
      setActionBusy("");
    }
  }

  if (!workspaceId) {
    return (
      <div className="mx-auto w-full max-w-4xl px-4 py-5 lg:px-6">
        <PageHeader title="Investigations" />
        <EmptyState
          title="Select a workspace first"
          hint="Investigations live inside a workspace. Create one in Overview to get started."
          action={<button type="button" onClick={onGoOverview} className={btnPrimary}>Go to Overview</button>}
        />
      </div>
    );
  }

  return (
    <div className="mx-auto w-full max-w-6xl px-4 py-5 lg:px-6">
      <PageHeader title="Investigations" description="Scoped collections of targets. The active investigation becomes the default context for the graph and new collections." >
        <button type="button" onClick={onRefresh} className={btnGhost}>
          <RefreshCw size={14} aria-hidden /> Refresh
        </button>
      </PageHeader>
      <ErrorBanner message={error || actionErr} onRetry={onRefresh} />

      <form onSubmit={submit} className="mb-5 border border-[#262626] bg-[#121212] p-4">
        <h3 className="text-sm font-medium text-white">New investigation</h3>
        <div className="mt-3 grid gap-3 md:grid-cols-3">
          <Field label="Title" htmlFor="inv-title">
            <input id="inv-title" value={title} onChange={(e) => setTitle(e.target.value)} placeholder="e.g. Acme supplier review" className={inputCls} required />
          </Field>
          <Field label="Scope" htmlFor="inv-scope" hint="Free-text scope sent to the API.">
            <input id="inv-scope" value={scope} onChange={(e) => setScope(e.target.value)} placeholder="What is in bounds?" className={inputCls} />
          </Field>
          <Field label="Targets" htmlFor="inv-targets" hint="One per line, or comma-separated.">
            <textarea
              id="inv-targets"
              value={targetsText}
              onChange={(e) => setTargetsText(e.target.value)}
              placeholder={"example.com\n192.0.2.10"}
              rows={2}
              className="w-full border border-[#2A2A2A] bg-[#101010] px-3 py-2 text-sm text-[#EDEDE8] placeholder:text-[#5E5B54] focus:border-[#1E9BF0] focus:outline-none"
            />
          </Field>
        </div>
        {formErr ? <p role="alert" className="mt-2 text-xs text-[#E5A49D]">{formErr}</p> : null}
        <button type="submit" disabled={busy || !title.trim()} className={`${btnPrimary} mt-3`}>
          {busy ? "Creating…" : "Create investigation"}
        </button>
      </form>

      {loading ? (
        <SkeletonRows rows={4} />
      ) : investigations.length === 0 ? (
        <EmptyState
          title="No investigations yet"
          hint="Create one above, add targets, then open it in the graph. Collections made with an active investigation are filed under it."
        />
      ) : (
        <ul className="space-y-2.5">
          {investigations.map((inv: any) => {
            const id = String(inv.id);
            const status = String(inv.status ?? "—");
            const targets: any[] = Array.isArray(inv.targets) ? inv.targets : [];
            const isActive = activeId === id;
            const busyThis = actionBusy === id;
            return (
              <li key={id} className={`border bg-[#121212] p-3.5 ${isActive ? "border-[#1E9BF0]" : "border-[#262626]"}`}>
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="min-w-0">
                    <p className="break-words text-sm font-medium text-white">{String(inv.title ?? inv.name ?? id)}</p>
                    <p className="tnum mt-0.5 text-[10px] text-[#6E6B63]">{id}</p>
                    {inv.scope ? <p className="mt-1 text-xs text-[#9A978E]">{String(inv.scope)}</p> : null}
                    {targets.length ? (
                      <p className="mt-1 text-[11px] text-[#9A978E]">
                        Targets: <span className="tnum text-[#B8B5AC]">{targets.map((t) => String(typeof t === "object" ? t?.value ?? t?.target ?? JSON.stringify(t) : t)).join(", ")}</span>
                      </p>
                    ) : null}
                    <p className="tnum mt-1 text-[11px] text-[#6E6B63]">
                      {[inv.created_at && `Created ${fmtDate(inv.created_at)}`, inv.updated_at && `Updated ${fmtDate(inv.updated_at)}`].filter(Boolean).join(" · ")}
                    </p>
                  </div>
                  <Chip tone={statusTone(status)}>{status}</Chip>
                </div>
                <div className="mt-3 flex flex-wrap gap-1.5">
                  <button type="button" onClick={() => onOpenInGraph(id)} className={btnSmall}>
                    Open in graph
                  </button>
                  <button
                    type="button"
                    onClick={() => onSelectActive(isActive ? null : id)}
                    aria-pressed={isActive}
                    className={btnSmall}
                  >
                    {isActive ? "Active context ✓" : "Make active"}
                  </button>
                  {status.toLowerCase().includes("paus") ? (
                    <button type="button" disabled={busyThis} onClick={() => setStatus(inv, "running")} className={btnSmall}>Resume</button>
                  ) : !["completed", "complete", "cancelled", "canceled"].includes(status.toLowerCase()) ? (
                    <button type="button" disabled={busyThis} onClick={() => setStatus(inv, "paused")} className={btnSmall}>Pause</button>
                  ) : null}
                  {!["completed", "complete"].includes(status.toLowerCase()) ? (
                    <button type="button" disabled={busyThis} onClick={() => setStatus(inv, "completed")} className={btnSmall}>Complete</button>
                  ) : null}
                  {!["cancelled", "canceled"].includes(status.toLowerCase()) ? (
                    <button type="button" disabled={busyThis} onClick={() => setStatus(inv, "cancelled")} className={`${btnSmall} text-[#E5A49D]`}>Cancel</button>
                  ) : null}
                </div>
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}

/* ============================== Entities ============================== */

export function EntitiesView({
  workspaceId,
  investigationId,
  onOpenInGraph,
  onCollected,
  onGoOverview,
}: {
  workspaceId: string | null;
  investigationId: string | null;
  onOpenInGraph: (n: OpenNode) => void;
  onCollected: (msg: string) => void;
  onGoOverview: () => void;
}) {
  const [type, setType] = useState("");
  const [q, setQ] = useState("");
  const [limit, setLimit] = useState(200);
  const [rows, setRows] = useState<any[] | null>(null);
  const [total, setTotal] = useState<number | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [nonce, setNonce] = useState(0);
  const [detail, setDetail] = useState<any | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [collectBusy, setCollectBusy] = useState(false);

  useEffect(() => {
    if (!workspaceId) {
      setRows(null);
      setLoading(false);
      return;
    }
    let cancelled = false;
    setLoading(true);
    setError("");
    listEntities({ workspace_id: workspaceId, type: type || null, q: q || null, limit })
      .then((r) => {
        if (cancelled) return;
        setRows(r.list);
        setTotal(r.total);
      })
      .catch((e) => {
        if (!cancelled) {
          setError(errMsg(e));
          setRows([]);
        }
      })
      .finally(() => !cancelled && setLoading(false));
    return () => {
      cancelled = true;
    };
  }, [workspaceId, type, limit, nonce]); // q applied on explicit search below

  async function pickRow(row: any) {
    const id = String(pick(row, ["id", "entity_id"]) ?? "");
    if (!id) return;
    setDetail({ ...row, _loading: true });
    setDetailLoading(true);
    try {
      const d = await getEntity(id);
      setDetail({ ...(typeof d === "object" ? d : {}), ...row, ...(typeof d === "object" ? d : {}), id: String((d as any)?.id ?? id) });
    } catch {
      setDetail(row);
    } finally {
      setDetailLoading(false);
    }
  }

  function entLabel(r: any): string {
    return String(
      pick(r, ["label", "name", "display_value", "normalized_value", "value"]) ??
        pick(r, ["id", "entity_id"]) ??
        "—"
    );
  }

  function toOpenNode(r: any): OpenNode {
    return {
      id: String(pick(r, ["id", "entity_id"]) ?? ""),
      label: entLabel(r),
      type: String(pick(r, ["type", "entity_type"]) ?? "entity"),
      confidence: typeof r.confidence === "number" ? r.confidence : null,
      meta: r.meta && typeof r.meta === "object" ? r.meta : {},
    };
  }

  async function collectOn(label: string) {
    if (!workspaceId) return;
    setCollectBusy(true);
    try {
      const r = await collect({ workspace_id: workspaceId, investigation_id: investigationId, target: label });
      onCollected(`Collection finished for “${label}” — run ${r.run_id ?? "—"}, ${r.evidence_ids?.length ?? 0} evidence items.`);
      setNonce((v) => v + 1);
    } catch (e) {
      setError(errMsg(e));
    } finally {
      setCollectBusy(false);
    }
  }

  return (
    <div className="mx-auto w-full max-w-6xl px-4 py-5 lg:px-6">
      <PageHeader title="Entities" description="Every entity stored in this workspace. Filter by type or run a text query against the entities endpoint." >
        <button type="button" onClick={() => setNonce((v) => v + 1)} className={btnGhost}>
          <RefreshCw size={14} aria-hidden /> Refresh
        </button>
      </PageHeader>
      <ErrorBanner message={error} onRetry={() => setNonce((v) => v + 1)} />
      {!workspaceId ? (
        <EmptyState title="Select a workspace" hint="Entities are scoped per workspace." action={<button type="button" onClick={onGoOverview} className={btnPrimary}>Go to Overview</button>} />
      ) : (
        <>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              setNonce((v) => v + 1);
            }}
            className="mb-4 flex flex-col gap-2 sm:flex-row"
          >
            <label htmlFor="ent-q" className="sr-only">Filter entities by text</label>
            <input id="ent-q" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Filter by text (label / value)…" className={`${inputCls} flex-1`} />
            <label htmlFor="ent-type" className="sr-only">Entity type</label>
            <select id="ent-type" value={type} onChange={(e) => setType(e.target.value)} className={selectCls}>
              {ENTITY_TYPES.map((t) => (
                <option key={t || "all"} value={t}>{t ? t : "All types"}</option>
              ))}
            </select>
            <button type="submit" className={btnPrimary}>Apply</button>
          </form>

          <div className="grid gap-4 lg:grid-cols-5">
            <div className="lg:col-span-3">
              {loading ? (
                <SkeletonRows rows={7} />
              ) : !rows || rows.length === 0 ? (
                <EmptyState title="No entities found" hint="Nothing matches in this workspace yet. Collect a target such as example.com from Overview to seed the graph." />
              ) : (
                <>
                  <p className="tnum mb-2 text-[11px] text-[#9A978E]">
                    Showing {rows.length}{total !== null ? ` of ${total}` : ""} entities
                  </p>
                  <div className="overflow-x-auto border border-[#262626] bg-[#121212]">
                    <table className="w-full border-collapse text-xs">
                      <thead>
                        <tr className="border-b border-[#262626] text-left text-[#9A978E]">
                          <th className="px-3 py-2 font-medium">Label</th>
                          <th className="px-3 py-2 font-medium">Type</th>
                          <th className="px-3 py-2 font-medium">Confidence</th>
                          <th className="hidden px-3 py-2 font-medium md:table-cell">First seen</th>
                          <th className="hidden px-3 py-2 font-medium xl:table-cell">Last seen</th>
                        </tr>
                      </thead>
                      <tbody>
                        {rows.map((r: any, i: number) => {
                          const meta = r.meta && typeof r.meta === "object" ? r.meta : {};
                          const sel = detail && String(detail.id) === String(pick(r, ["id", "entity_id"]));
                          return (
                            <tr
                              key={String(pick(r, ["id", "entity_id"]) ?? i)}
                              onClick={() => pickRow(r)}
                              className={`cursor-pointer border-b border-[#1C1C1C] hover:bg-[#161616] ${sel ? "bg-[#101823] shadow-[inset_2px_0_0_#1E9BF0]" : ""}`}
                              tabIndex={0}
                              onKeyDown={(e) => e.key === "Enter" && pickRow(r)}
                              aria-label={`Open details for ${entLabel(r)}`}
                            >
                              <td className="max-w-[260px] truncate px-3 py-2 text-[#EDEDE8]" title={entLabel(r)}>{entLabel(r)}</td>
                              <td className="px-3 py-2"><Chip tone="blue">{String(pick(r, ["type", "entity_type"]) ?? "entity")}</Chip></td>
                              <td className="tnum whitespace-nowrap px-3 py-2 text-[#B8B5AC]">{fmtConf(pick(r, ["confidence"]) ?? meta.confidence)}{typeof r.confidence === "number" ? ` · ${confLabel(r.confidence)}` : ""}</td>
                              <td className="tnum hidden whitespace-nowrap px-3 py-2 text-[#9A978E] md:table-cell">{fmtDate(pick(meta, ["first_seen"]) ?? pick(r, ["first_seen", "created_at"]))}</td>
                              <td className="tnum hidden whitespace-nowrap px-3 py-2 text-[#9A978E] xl:table-cell">{fmtDate(pick(meta, ["last_seen"]) ?? pick(r, ["last_seen", "updated_at"]))}</td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                  {total === null && rows.length >= limit ? (
                    <button type="button" onClick={() => setLimit((l) => l + 200)} className={`${btnSmall} mt-3`}>
                      Load more
                    </button>
                  ) : null}
                </>
              )}
            </div>

            <div className="lg:col-span-2">
              {detail ? (
                <section aria-label="Entity detail" className="border border-[#262626] bg-[#121212] p-4">
                  <p className="micro-label">Entity detail</p>
                  <h3 className="mt-1 break-words text-base font-semibold text-white">{entLabel(detail)}</h3>
                  <p className="tnum mt-0.5 break-all text-[10px] text-[#6E6B63]">{String(detail.id)}</p>
                  <div className="mt-2 flex flex-wrap gap-1.5">
                    <Chip tone="blue">{String(pick(detail, ["type", "entity_type"]) ?? "entity")}</Chip>
                    {detail.verification ? <Chip>{String(detail.verification)}</Chip> : null}
                    {typeof detail.confidence === "number" ? <Chip>{fmtConf(detail.confidence)} confidence</Chip> : null}
                  </div>
                  <div className="mt-3">
                    {detailLoading ? <Spinner label="Loading detail…" /> : <AttrMini obj={{ ...detail, ...(detail.meta ?? {}) }} exclude={["id", "label", "name", "display_value", "normalized_value", "workspace_id", "type", "entity_type", "confidence", "verification", "relationships", "evidence", "_loading"]} />}
                  </div>
                  {Array.isArray(detail.relationships) && detail.relationships.length ? (
                    <div className="mt-3">
                      <p className="micro-label mb-1.5">Relationships</p>
                      <ul className="max-h-64 space-y-1.5 overflow-y-auto pr-1">
                        {detail.relationships.map((r: any, i: number) => {
                          const other = r.other && typeof r.other === "object" ? r.other : {};
                          const otherLabel = String(
                            other.display_value || other.normalized_value || other.label || other.name || other.id || "—"
                          );
                          return (
                            <li key={i} className="flex items-baseline gap-2 text-xs">
                              <span className="shrink-0 text-[#1E9BF0]" aria-hidden>{r.direction === "out" ? "→" : "←"}</span>
                              <span className="shrink-0 text-[#9A978E]">{String(r.type || "related")}</span>
                              <span className="break-words text-[#EDEDE8]">{otherLabel}</span>
                              {typeof r.confidence === "number" ? (
                                <span className="tnum ml-auto shrink-0 text-[#6E6B63]">{fmtConf(r.confidence)}</span>
                              ) : null}
                            </li>
                          );
                        })}
                      </ul>
                    </div>
                  ) : null}
                  <div className="mt-4 flex flex-wrap gap-2">
                    <button type="button" onClick={() => onOpenInGraph(toOpenNode(detail))} className={btnPrimary}>Open in graph</button>
                    <button
                      type="button"
                      disabled={collectBusy}
                      onClick={() => collectOn(entLabel(detail))}
                      className={btnGhost}
                    >
                      <Radar size={14} aria-hidden /> {collectBusy ? "Collecting…" : "Collect on this"}
                    </button>
                  </div>
                </section>
              ) : (
                <EmptyState title="Select an entity" hint="Click a row to inspect its attributes, then open it in the graph or collect on it." />
              )}
            </div>
          </div>
        </>
      )}
    </div>
  );
}

/* ============================== Threat Intel ============================== */

/* ============================== Control Center ============================== */

function ControlSection({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section aria-label={title} className="border border-[#262626] bg-[#121212] p-4">
      <h3 className="text-sm font-medium text-white">{title}</h3>
      <div className="mt-3">{children}</div>
    </section>
  );
}

export function ControlView({
  workspaceId,
  user,
  onGoOverview,
}: {
  workspaceId: string | null;
  user: any;
  onGoOverview: () => void;
}) {
  const [msg, setMsg] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState("");
  const [worker, setWorker] = useState<any>(null);
  const [interval, setInterval] = useState("60");
  const [tor, setTor] = useState<any>(null);
  const [settings, setSettings] = useState<any>(null);
  const [form, setForm] = useState<Record<string, string>>({});
  const [migrate, setMigrate] = useState<any>(null);
  const [evals, setEvals] = useState<any[]>([]);
  const [agentRuns, setAgentRuns] = useState<any[]>([]);
  const [retentionDays, setRetentionDays] = useState("90");
  const [jobs, setJobs] = useState<any[]>([]);
  const [asyncTarget, setAsyncTarget] = useState("example.com");
  const [sessions, setSessions] = useState<any[]>([]);
  const [usage, setUsage] = useState<any>(null);
  const [resetEmail, setResetEmail] = useState("");
  const [resetLink, setResetLink] = useState("");
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([]);
  const [drill, setDrill] = useState<any>(null);
  const [backupInfo, setBackupInfo] = useState<any>(null);
  const [benches, setBenches] = useState<any[]>([]);
  const [preflight, setPreflight] = useState<any>(null);
  const [ports, setPorts] = useState({ backend: "8000", web: "3000" });
  const [mfaEnrollData, setMfaEnrollData] = useState<any>(null);
  const [mfaCode, setMfaCode] = useState("");
  const [disablePw, setDisablePw] = useState("");
  const [ssoConfigured, setSsoConfigured] = useState(false);
  const mfaEnabled = Boolean(user?.mfa_enabled);

  const wrap = async (label: string, fn: () => Promise<void>) => {
    setBusy(label);
    setError("");
    try {
      await fn();
    } catch (e) {
      setError(errMsg(e));
    } finally {
      setBusy("");
    }
  };

  const loadAll = useCallback(async () => {
    try {
      const [w, t, s, m, ev, bn, pre, oidc, ag, jb, ss, us] = await Promise.allSettled([
        getWorkerStatus(), getTorStatus(), getAdminSettings(), getMigrateStatus(),
        listEvalRuns(workspaceId), listBenchmarkRuns(workspaceId),
        getPreflight(Number(ports.backend) || 8000, Number(ports.web) || 3000),
        getOidcStatus(),
        listAgentRuns(workspaceId),
        listJobs(workspaceId),
        getSessions(),
        getUsageSummary(workspaceId),
      ]);
      if (w.status === "fulfilled") setWorker(w.value);
      if (t.status === "fulfilled") setTor(t.value);
      if (s.status === "fulfilled") {
        setSettings(s.value);
        if (s.value.WORKER_INTERVAL_MINUTES) setInterval(String(s.value.WORKER_INTERVAL_MINUTES));
      }
      if (m.status === "fulfilled") setMigrate(m.value);
      if (ev.status === "fulfilled") setEvals(ev.value);
      if (bn.status === "fulfilled") setBenches(bn.value);
      if (pre.status === "fulfilled") setPreflight(pre.value);
      if (oidc.status === "fulfilled") setSsoConfigured(Boolean(oidc.value.configured));
      if (ag.status === "fulfilled") setAgentRuns(ag.value);
      if (jb.status === "fulfilled") setJobs(jb.value);
      if (ss.status === "fulfilled") setSessions(ss.value);
      if (us.status === "fulfilled") setUsage(us.value);
      const denied = [w, t, s].some(
        (x) => x.status === "rejected" && /403|Platform admin/.test(errMsg(x.reason)));
      if (denied) setError("Platform admin role (owner/admin) required for the Control Center. Your account is an analyst — ask a workspace owner to elevate it.");
      else if (s.status === "rejected") setError(errMsg(s.reason));
    } catch (e) {
      setError(errMsg(e));
    }
  }, [workspaceId, ports.backend, ports.web]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  function setF(key: string, val: string) {
    setForm((f) => ({ ...f, [key]: val }));
  }

  async function saveSettings() {
    await wrap("settings", async () => {
      const values: Record<string, string> = {};
      for (const [k, v] of Object.entries(form)) {
        if (v !== "") values[k] = v;
      }
      // Secret fields left blank are intentionally NOT sent (blank = unchanged
      // in this form; clear an override via the API with an explicit "").
      const r = await updateAdminSettings(values);
      setSettings(r.settings);
      setForm({});
      setMsg(`Settings saved (${Object.keys(values).join(", ") || "none changed"}). Effective immediately — no restart.`);
      await loadAll();
    });
  }

  async function downloadConfig(kind: string) {
    await wrap("configs", async () => {
      const cfgs = await getDeploymentConfigs(
        Number(ports.backend) || 8000, Number(ports.web) || 3000);
      const text = cfgs[kind];
      downloadFile(`trace-${kind}`, new Blob([String(text)], { type: "text/plain" }), "text/plain");
      setMsg(`Downloaded ${kind} (ports ${ports.backend}/${ports.web}).`);
    });
  }

  const f = (key: string) => form[key] ?? (settings?.[key] != null ? String(settings[key]) : "");

  return (
    <div className="mx-auto w-full max-w-6xl px-4 py-5 lg:px-6">
      <PageHeader
        title="Control Center"
        description="Run the whole platform from here — scheduler, Tor, proxy, LLM provider, auth security, migrations, AI evaluation, benchmarks and deployment. Everything applies live; no scripts or restarts needed."
      />
      <ErrorBanner message={error} onRetry={() => void loadAll()} />
      {msg ? <p role="status" className="mb-4 border border-[#274435] bg-[#0F1D16] px-3 py-2 text-xs text-[#96C9AE]">{msg}</p> : null}
      <div className="grid gap-4 lg:grid-cols-2">
        <ControlSection title="Background worker & scheduler">
          <p className="text-xs text-[#9A978E]">
            Continuously re-checks every monitoring watch (DNS + certificate-transparency diffs) and
            creates deduplicated alerts. It auto-starts with the API (interval below). Status:{" "}
            <Chip tone={worker?.running ? "green" : "neutral"}>{worker ? (worker.running ? "RUNNING" : "STOPPED") : "…"}</Chip>
          </p>
          {worker?.last_run_at ? (
            <p className="mt-2 text-[11px] text-[#6E6B63]">Last run {String(worker.last_run_at)} — {worker.last_result ? `${worker.last_result.checks ?? 0} checks, ${worker.last_result.alerts_created ?? 0} alerts` : "—"}</p>
          ) : null}
          <div className="mt-3 flex flex-wrap items-end gap-2">
            <Field label="Interval (minutes)" htmlFor="cc-interval">
              <input id="cc-interval" type="number" min={1} value={interval} onChange={(e) => setInterval(e.target.value)} className={inputCls} />
            </Field>
            <button type="button" className={btnPrimary} disabled={busy !== ""} onClick={() => void wrap("worker-start", async () => { setWorker(await startWorker(Number(interval) || 60)); setMsg("Scheduler started."); })}>
              {busy === "worker-start" ? "Starting…" : "Start"}
            </button>
            <button type="button" className={btnGhost} disabled={busy !== ""} onClick={() => void wrap("worker-stop", async () => { setWorker(await stopWorker()); setMsg("Scheduler stopped."); })}>
              Stop
            </button>
            <button type="button" className={btnGhost} disabled={busy !== ""} onClick={() => void wrap("worker-run", async () => { const r = await runWorkerNow(); setMsg(`Monitoring pass complete: ${r.checks} checks, ${r.alerts_created} new alerts across ${r.workspaces} workspace(s).`); await loadAll(); })}>
              {busy === "worker-run" ? "Running…" : "Run monitoring now"}
            </button>
          </div>
        </ControlSection>

        <ControlSection title="Tor sidecar (dark web) & egress">
          <p className="text-xs text-[#9A978E]">
            Bundle present: <b className="text-[#EDEDE8]">{tor ? (tor.bundle_present ? "yes" : "no") : "…"}</b> ·
            SOCKS: <span className="tnum">{tor?.socks_url ?? "—"}</span> ·
            Running: <Chip tone={tor?.running ? "green" : "red"}>{tor ? (tor.running ? "LISTENING" : "STOPPED") : "…"}</Chip>
          </p>
          <p className="mt-1 text-[11px] text-[#6E6B63]">.onion collection runs only through Tor. Start it here — no terminal needed.</p>
          <div className="mt-3 flex gap-2">
            <button type="button" className={btnPrimary} disabled={busy !== ""} onClick={() => void wrap("tor-start", async () => { const r = await startTor(); setTor(r); setMsg(r.already_running ? "Tor was already running." : `Tor started (pid ${r.pid}). Circuit builds in ~10-30s.`); })}>
              {busy === "tor-start" ? "Starting…" : "Start Tor"}
            </button>
            <button type="button" className={btnGhost} disabled={busy !== ""} onClick={() => void wrap("tor-stop", async () => { setTor(await stopTor()); setMsg("Tor stopped."); })}>
              Stop Tor
            </button>
          </div>
          <div className="mt-4">
            <EgressPanel />
          </div>
        </ControlSection>

        <ControlSection title="Proxy, LLM provider & auth policy">
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="sm:col-span-2">
              <Field label="Clearnet proxy URL (TRACE_PROXY_URL)" htmlFor="cc-proxy" hint="Empty = direct (your IP visible). socks5:// supported.">
                <input id="cc-proxy" value={f("TRACE_PROXY_URL")} onChange={(e) => setF("TRACE_PROXY_URL", e.target.value)} placeholder="http://user:pass@proxy:8080" className={inputCls} />
              </Field>
            </div>
            <Field label="LLM provider" htmlFor="cc-llm-provider">
              <select id="cc-llm-provider" value={f("LLM_PROVIDER") || "opencode-go"} onChange={(e) => setF("LLM_PROVIDER", e.target.value)} className={`${selectCls} w-full`}>
                <option value="opencode-go">opencode-go</option>
                <option value="openai">openai</option>
                <option value="anthropic">anthropic</option>
                <option value="openrouter">openrouter</option>
                <option value="ollama">ollama</option>
                <option value="custom">custom</option>
              </select>
            </Field>
            <Field label="LLM model" htmlFor="cc-llm-model">
              <input id="cc-llm-model" value={f("LLM_MODEL")} onChange={(e) => setF("LLM_MODEL", e.target.value)} placeholder="muse-ember-1.1-free" className={inputCls} />
            </Field>
            <div className="sm:col-span-2">
              <Field label="LLM base URL (optional override)" htmlFor="cc-llm-base">
                <input id="cc-llm-base" value={f("LLM_BASE_URL")} onChange={(e) => setF("LLM_BASE_URL", e.target.value)} placeholder="https://opencode.ai/zen/go/v1" className={inputCls} />
              </Field>
            </div>
            <div className="sm:col-span-2">
              <Field label={`LLM API key ${settings?.LLM_API_KEY_CONFIGURED ? "(configured — blank keeps it)" : "(not configured)"}`} htmlFor="cc-llm-key">
                <input id="cc-llm-key" type="password" value={form.LLM_API_KEY ?? ""} onChange={(e) => setF("LLM_API_KEY", e.target.value)} placeholder="sk-… (stored server-side only)" className={inputCls} autoComplete="off" />
              </Field>
            </div>
            <div className="sm:col-span-2">
              <Field label={`Have I Been Pwned API key ${settings?.HIBP_API_KEY_CONFIGURED ? "(configured — blank keeps it)" : "(not configured)"}`} htmlFor="cc-hibp-key">
                <input id="cc-hibp-key" type="password" value={form.HIBP_API_KEY ?? ""} onChange={(e) => setF("HIBP_API_KEY", e.target.value)} placeholder="… (stored server-side only)" className={inputCls} autoComplete="off" />
              </Field>
            </div>
            <div className="sm:col-span-2">
              <Field label={`VirusTotal API key ${settings?.VT_API_KEY_CONFIGURED ? "(configured — blank keeps it)" : "(not configured)"}`} htmlFor="cc-vt-key">
                <input id="cc-vt-key" type="password" value={form.VT_API_KEY ?? ""} onChange={(e) => setF("VT_API_KEY", e.target.value)} placeholder="… (stored server-side only)" className={inputCls} autoComplete="off" />
              </Field>
            </div>
            <Field label="Session TTL (hours)" htmlFor="cc-ttl">
              <input id="cc-ttl" type="number" min={1} value={f("SESSION_TTL_HOURS")} onChange={(e) => setF("SESSION_TTL_HOURS", e.target.value)} className={inputCls} />
            </Field>
            <Field label="Login failures before lockout" htmlFor="cc-loginmax">
              <input id="cc-loginmax" type="number" min={1} value={f("LOGIN_MAX_FAILED")} onChange={(e) => setF("LOGIN_MAX_FAILED", e.target.value)} className={inputCls} />
            </Field>
            <Field label="DNS-over-HTTPS" htmlFor="cc-doh">
              <select id="cc-doh" value={form.TRACE_USE_DOH ?? (settings?.TRACE_USE_DOH ? "1" : "")} onChange={(e) => setF("TRACE_USE_DOH", e.target.value)} className={`${selectCls} w-full`}>
                <option value="">Auto (on when proxy set)</option>
                <option value="1">Force on</option>
                <option value="0">Force off</option>
              </select>
            </Field>
            <Field label="Tor auto-start with API" htmlFor="cc-torauto" hint="Starts the Tor sidecar automatically when the API boots.">
              <select id="cc-torauto" value={form.TOR_AUTOSTART ?? (settings?.TOR_AUTOSTART ? "1" : "")} onChange={(e) => setF("TOR_AUTOSTART", e.target.value)} className={`${selectCls} w-full`}>
                <option value="">Off (manual Start Tor above)</option>
                <option value="1">On — start Tor with the API</option>
                <option value="0">Off (explicit)</option>
              </select>
            </Field>
            <Field label="Active host probing" htmlFor="cc-hostprobe" hint="Bounded TCP probe of 16 common ports on public IPs, tunnelled through your proxy/Tor when configured.">
              <select id="cc-hostprobe" value={form.TRACE_HOST_PROBE ?? (settings ? (settings.TRACE_HOST_PROBE ? "1" : "0") : "1")} onChange={(e) => setF("TRACE_HOST_PROBE", e.target.value)} className={`${selectCls} w-full`}>
                <option value="1">On (16 common ports, public IPs)</option>
                <option value="0">Off (passive sources only)</option>
              </select>
            </Field>
          </div>
          <button type="button" className={`${btnPrimary} mt-3`} disabled={busy !== ""} onClick={() => void saveSettings()}>
            {busy === "settings" ? "Saving…" : "Save settings"}
          </button>
          <p className="mt-2 text-[11px] text-[#6E6B63]">Keys are write-only here: the API never returns them, only whether one is configured.</p>
        </ControlSection>

        <ControlSection title="Security: MFA & SSO">
          <p className="text-xs text-[#9A978E]">
            Two-factor authentication: <Chip tone={mfaEnabled ? "green" : "neutral"}>{mfaEnabled ? "ENABLED" : "DISABLED"}</Chip>
          </p>
          {!mfaEnabled ? (
            <div className="mt-3 space-y-3">
              <button type="button" className={btnPrimary} disabled={busy !== ""} onClick={() => void wrap("mfa-enroll", async () => setMfaEnrollData(await mfaEnroll()))}>
                {busy === "mfa-enroll" ? "Enrolling…" : "Enroll authenticator app"}
              </button>
              {mfaEnrollData ? (
                <div>
                  <p className="text-[11px] text-[#9A978E]">Scan with your authenticator, then enter a 6-digit code:</p>
                  {/* eslint-disable-next-line @next/next/no-img-element */}
                  <img src={mfaEnrollData.qr_svg} alt="MFA QR code" className="mt-2 h-36 w-36 bg-white p-1" />
                  <p className="tnum mt-1 break-all text-[11px] text-[#6E6B63]">Secret: {mfaEnrollData.secret}</p>
                  {Array.isArray(mfaEnrollData.recovery_codes) && mfaEnrollData.recovery_codes.length ? (
                    <div className="mt-2 border border-[#4A4224] bg-[#1D1A0E] p-2">
                      <p className="text-[11px] text-[#D8C77E]">Save these recovery codes now — shown once, each works a single time if you lose your authenticator:</p>
                      <p className="tnum mt-1 break-all text-[11px] text-[#EDEDE8]">{mfaEnrollData.recovery_codes.join("  ")}</p>
                    </div>
                  ) : null}
                  <div className="mt-2 flex gap-2">
                    <input value={mfaCode} onChange={(e) => setMfaCode(e.target.value)} placeholder="6-digit code" inputMode="numeric" aria-label="MFA code" className={inputCls} />
                    <button type="button" className={btnPrimary} disabled={busy !== "" || mfaCode.length < 6} onClick={() => void wrap("mfa-verify", async () => { await mfaVerify(mfaCode); setMfaEnrollData(null); setMfaCode(""); setMsg("MFA enabled — next sign-in will require a code."); window.location.reload(); })}>
                      Verify & enable
                    </button>
                  </div>
                </div>
              ) : null}
            </div>
          ) : (
            <div className="mt-3 flex flex-wrap items-end gap-2">
              <Field label="Password" htmlFor="cc-mfa-pw">
                <input id="cc-mfa-pw" type="password" value={disablePw} onChange={(e) => setDisablePw(e.target.value)} className={inputCls} autoComplete="current-password" />
              </Field>
              <Field label="Authenticator code" htmlFor="cc-mfa-code">
                <input id="cc-mfa-code" value={mfaCode} onChange={(e) => setMfaCode(e.target.value)} placeholder="6-digit code" inputMode="numeric" className={inputCls} />
              </Field>
              <button type="button" className={btnGhost} disabled={busy !== "" || mfaCode.length < 6 || !disablePw} onClick={() => void wrap("mfa-disable", async () => { await mfaDisable(disablePw, mfaCode); setMsg("MFA disabled."); window.location.reload(); })}>
                Disable MFA
              </button>
            </div>
          )}
          <div className="mt-4 border-t border-[#222222] pt-3">
            <p className="text-xs text-[#9A978E]">
              SSO (OIDC): <Chip tone={ssoConfigured ? "green" : "neutral"}>{ssoConfigured ? "CONFIGURED" : "NOT CONFIGURED"}</Chip>
            </p>
            <div className="mt-2 grid gap-3 sm:grid-cols-2">
              <Field label="OIDC issuer URL" htmlFor="cc-oidc-issuer">
                <input id="cc-oidc-issuer" value={f("OIDC_ISSUER")} onChange={(e) => setF("OIDC_ISSUER", e.target.value)} placeholder="https://accounts.google.com" className={inputCls} />
              </Field>
              <Field label="OIDC client ID" htmlFor="cc-oidc-client">
                <input id="cc-oidc-client" value={f("OIDC_CLIENT_ID")} onChange={(e) => setF("OIDC_CLIENT_ID", e.target.value)} className={inputCls} />
              </Field>
              <div className="sm:col-span-2">
                <Field label={`OIDC client secret ${settings?.OIDC_CLIENT_SECRET_CONFIGURED ? "(configured)" : ""}`} htmlFor="cc-oidc-secret">
                  <input id="cc-oidc-secret" type="password" value={form.OIDC_CLIENT_SECRET ?? ""} onChange={(e) => setF("OIDC_CLIENT_SECRET", e.target.value)} className={inputCls} autoComplete="off" />
                </Field>
              </div>
            </div>
            <div className="mt-2 flex gap-2">
              <button type="button" className={btnGhost} disabled={busy !== ""} onClick={() => void saveSettings()}>Save SSO settings</button>
              {ssoConfigured ? (
                <a href={oidcLoginUrl()} className={btnPrimary}>Sign in with SSO</a>
              ) : null}
            </div>
            <p className="mt-1 text-[11px] text-[#6E6B63]">Register the redirect URI shown by your IdP as <span className="tnum">…/api/v1/auth/oidc/callback</span> on the API origin.</p>
          </div>
        </ControlSection>

        <ControlSection title="Sessions, recovery codes & password reset">
          <p className="micro-label">Your active sessions</p>
          <ul className="mt-2 space-y-1.5">
            {sessions.map((s: any) => (
              <li key={s.id} className="flex flex-wrap items-center gap-2 text-[11px] text-[#9A978E]">
                <span className="tnum text-[#EDEDE8]">{fmtDate(s.created_at)}</span>
                {s.current ? <Chip tone="green">THIS SESSION</Chip> : null}
                <button type="button" className={btnSmall} disabled={busy !== ""} onClick={() => void wrap("sess-revoke", async () => { await revokeSession(s.id); setSessions(await getSessions()); setMsg("Session revoked."); })}>
                  Revoke
                </button>
              </li>
            ))}
            {sessions.length === 0 ? <li className="text-[11px] text-[#6E6B63]">No sessions listed.</li> : null}
          </ul>
          {mfaEnabled ? (
            <div className="mt-4 border-t border-[#222222] pt-3">
              <p className="text-xs text-[#9A978E]">Regenerate MFA recovery codes (old codes stop working immediately). Current password required:</p>
              <div className="mt-2 flex flex-wrap items-end gap-2">
                <Field label="Password" htmlFor="cc-recovery-pw">
                  <input id="cc-recovery-pw" type="password" value={disablePw} onChange={(e) => setDisablePw(e.target.value)} className={inputCls} autoComplete="current-password" />
                </Field>
                <button type="button" className={btnPrimary} disabled={busy !== "" || !disablePw} onClick={() => void wrap("recovery", async () => { const r = await mfaRegenerateRecovery(disablePw); setRecoveryCodes(r.recovery_codes ?? []); })}>
                  Generate new codes
                </button>
              </div>
              {recoveryCodes.length ? (
                <p className="tnum mt-2 break-all text-[11px] text-[#EDEDE8]">New codes (shown once): {recoveryCodes.join("  ")}</p>
              ) : null}
            </div>
          ) : null}
          <div className="mt-4 border-t border-[#222222] pt-3">
            <p className="text-xs text-[#9A978E]">Generate a password-reset link for a user (deliver it through your own secure channel):</p>
            <div className="mt-2 flex flex-wrap items-end gap-2">
              <Field label="User email" htmlFor="cc-reset-email">
                <input id="cc-reset-email" type="email" value={resetEmail} onChange={(e) => setResetEmail(e.target.value)} className={inputCls} />
              </Field>
              <button type="button" className={btnGhost} disabled={busy !== "" || !resetEmail.trim()} onClick={() => void wrap("resetlink", async () => { const r = await adminPasswordResetLink(resetEmail.trim()); setResetLink(r.reset_url); })}>
                Generate reset link
              </button>
            </div>
            {resetLink ? <p className="tnum mt-2 break-all text-[11px] text-[#7FC4F5]">{resetLink}</p> : null}
          </div>
        </ControlSection>

        <ControlSection title="Database migrations (Alembic)">
          <p className="text-xs text-[#9A978E]">
            Head: <span className="tnum text-[#EDEDE8]">{migrate?.head ?? "…"}</span> ·
            Current: <span className="tnum text-[#EDEDE8]">{migrate?.current ?? "unstamped"}</span> ·
            Tables: <span className="tnum">{migrate?.table_count ?? "—"}</span>{" "}
            {migrate?.up_to_date ? <Chip tone="green">UP TO DATE</Chip> : <Chip tone="olive">UPGRADE AVAILABLE</Chip>}
          </p>
          <button type="button" className={`${btnPrimary} mt-3`} disabled={busy !== ""} onClick={() => void wrap("migrate", async () => { const r = await runMigrations(); setMigrate(r); setMsg(`Migrations applied. Now at ${r.current}.`); })}>
            {busy === "migrate" ? "Migrating…" : "Run migrations"}
          </button>
        </ControlSection>

        <ControlSection title="AI evaluation harness">
          <p className="text-xs text-[#9A978E]">
            Formal cases over seeded evidence: grounded citations, insufficiency flagging,
            fabricated-citation rejection, prompt-injection containment, live-LLM validity.
            Runs against the active workspace; fixtures are removed afterwards.
          </p>
          {usage ? (
            <p className="mt-2 text-[11px] text-[#6E6B63]">
              LLM usage (all workspaces): {usage.total_calls} calls · est. cost ${usage.total_est_cost_usd}
              {Object.entries(usage.by_model ?? {}).map(([k, v]: any) => ` · ${k}: ${v.calls} calls / ${v.prompt_tokens + v.completion_tokens} tok`).join("")}
            </p>
          ) : null}
          <button type="button" className={`${btnPrimary} mt-3`} disabled={busy !== "" || !workspaceId} onClick={() => void wrap("eval", async () => { const r = await runEval(workspaceId!); setMsg(`Eval complete: ${r.summary.passed}/${r.summary.total} passed.`); setEvals(await listEvalRuns(workspaceId)); })}>
            {busy === "eval" ? "Running eval…" : "Run evaluation"}
          </button>
          {!workspaceId ? <p className="mt-2 text-[11px] text-[#D8C77E]">Select a workspace first.</p> : null}
          <div className="mt-3 space-y-2">
            {evals.slice(0, 3).map((r: any) => (
              <details key={r.id} className="border border-[#222222] bg-[#101010] px-3 py-2">
                <summary className="cursor-pointer text-xs text-[#EDEDE8]">
                  {fmtDate(r.created_at)} — {r.summary?.passed}/{r.summary?.total} passed
                  {r.summary?.llm_configured ? " (live LLM)" : " (extractive)"}
                </summary>
                <ul className="mt-2 space-y-1">
                  {(r.cases ?? []).map((c: any) => (
                    <li key={c.name} className="text-[11px] text-[#9A978E]">
                      <Chip tone={c.passed ? "green" : "red"}>{c.passed ? "PASS" : "FAIL"}</Chip>{" "}
                      <span className="text-[#EDEDE8]">{c.name}</span> · {c.duration_ms}ms — {trunc(c.detail, 140)}
                    </li>
                  ))}
                </ul>
              </details>
            ))}
            {evals.length === 0 ? <p className="text-[11px] text-[#6E6B63]">No eval runs yet.</p> : null}
          </div>
          <p className="micro-label mt-4">Agent runs (planner · extractor · verifier)</p>
          <div className="mt-2 space-y-1">
            {agentRuns.slice(0, 6).map((r: any) => (
              <p key={r.id} className="text-[11px] text-[#9A978E]">
                <Chip tone="blue">{r.agent_name}</Chip>{" "}
                <span className="text-[#EDEDE8]">{trunc(r.target, 40)}</span> · {fmtDate(r.created_at)} · {r.status}
              </p>
            ))}
            {agentRuns.length === 0 ? (
              <p className="text-[11px] text-[#6E6B63]">No agent runs yet — they fire automatically on free-text (company/keyword) collections.</p>
            ) : null}
          </div>
        </ControlSection>

        <ControlSection title="Performance benchmarks">
          <p className="text-xs text-[#9A978E]">
            Measured live against this stack: health/search/graph/entities latency, report
            generation (JSON + PDF bytes), and 8-way concurrent search. Numbers persist per run.
          </p>
          <button type="button" className={`${btnPrimary} mt-3`} disabled={busy !== "" || !workspaceId} onClick={() => void wrap("bench", async () => { const r = await runBenchmark(workspaceId!); setMsg("Benchmarks complete."); setBenches(await listBenchmarkRuns(workspaceId)); void r; })}>
            {busy === "bench" ? "Benchmarking…" : "Run benchmarks"}
          </button>
          {benches[0] ? (
            <div className="mt-3 overflow-x-auto">
              <table className="w-full border-collapse text-[11px]">
                <thead>
                  <tr className="border-b border-[#262626] text-left text-[#9A978E]">
                    <th className="py-1.5 pr-3 font-medium">Metric</th>
                    <th className="py-1.5 pr-3 font-medium">n</th>
                    <th className="py-1.5 pr-3 font-medium">mean ms</th>
                    <th className="py-1.5 pr-3 font-medium">p50 ms</th>
                    <th className="py-1.5 pr-3 font-medium">p95 ms</th>
                    <th className="py-1.5 font-medium">errors</th>
                  </tr>
                </thead>
                <tbody>
                  {Object.values(benches[0].metrics ?? {}).map((m: any) => (
                    <tr key={m.name} className="border-b border-[#1C1C1C] text-[#CFCBC2]">
                      <td className="py-1.5 pr-3 text-[#EDEDE8]">{m.name}{m.bytes ? ` (${m.bytes} B)` : ""}</td>
                      <td className="tnum py-1.5 pr-3">{m.count}</td>
                      <td className="tnum py-1.5 pr-3">{m.mean_ms ?? "—"}</td>
                      <td className="tnum py-1.5 pr-3">{m.p50_ms ?? "—"}</td>
                      <td className="tnum py-1.5 pr-3">{m.p95_ms ?? "—"}</td>
                      <td className="tnum py-1.5">{m.errors}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              <p className="mt-2 text-[11px] text-[#6E6B63]">
                Latest run {fmtDate(benches[0].created_at)} · entities {benches[0].summary?.counts?.entities} ·
                evidence {benches[0].summary?.counts?.evidence} · relationships {benches[0].summary?.counts?.relationships}
              </p>
            </div>
          ) : (
            <p className="mt-2 text-[11px] text-[#6E6B63]">No benchmark runs yet.</p>
          )}
        </ControlSection>

        <ControlSection title="Background jobs (durable queue)">
          <p className="text-xs text-[#9A978E]">
            Collections can run as durable queued jobs processed by the worker — they survive
            restarts and report progress here. Synchronous collect from Overview works as before.
          </p>
          <div className="mt-3 flex flex-wrap items-end gap-2">
            <Field label="Target (domain, company, phrase…)" htmlFor="cc-job-target">
              <input id="cc-job-target" value={asyncTarget} onChange={(e) => setAsyncTarget(e.target.value)} className={inputCls} />
            </Field>
            <button type="button" className={btnPrimary} disabled={busy !== "" || !workspaceId || !asyncTarget.trim()} onClick={() => void wrap("job", async () => { const j = await collectAsync({ workspace_id: workspaceId!, target: asyncTarget.trim() }); setMsg(`Job queued (${j.id?.slice(0, 8)}…) — worker picked it up automatically.`); setJobs(await listJobs(workspaceId)); })}>
              {busy === "job" ? "Queueing…" : "Enqueue collect job"}
            </button>
            <button type="button" className={btnGhost} disabled={busy !== ""} onClick={() => void wrap("jobs-refresh", async () => setJobs(await listJobs(workspaceId)))}>
              Refresh jobs
            </button>
          </div>
          <ul className="mt-3 space-y-1.5">
            {jobs.slice(0, 8).map((j: any) => (
              <li key={j.id} className="flex flex-wrap items-center gap-2 text-[11px] text-[#9A978E]">
                <Chip tone={j.status === "completed" ? "green" : j.status === "failed" ? "red" : j.status === "running" ? "blue" : "neutral"}>
                  {String(j.status).toUpperCase()}
                </Chip>
                <span className="text-[#EDEDE8]">{j.kind}</span>
                <span className="tnum">{trunc(String(j.payload?.target ?? ""), 36)}</span>
                <span>{fmtDate(j.created_at)}</span>
                {j.result ? <span>· {j.result.evidence_count ?? j.result.alerts_created ?? ""} done</span> : null}
                {j.error ? <span className="text-[#E5A49D]">· {trunc(j.error, 80)}</span> : null}
                {j.status === "queued" ? (
                  <button type="button" className={btnSmall} onClick={() => void wrap("job-cancel", async () => { await cancelJob(j.id); setJobs(await listJobs(workspaceId)); })}>
                    Cancel
                  </button>
                ) : null}
              </li>
            ))}
            {jobs.length === 0 ? <li className="text-[11px] text-[#6E6B63]">No jobs yet.</li> : null}
          </ul>
        </ControlSection>

        <ControlSection title="Deployment: preflight & service configs">
          <div className="flex flex-wrap items-end gap-2">
            <Field label="Backend port" htmlFor="cc-bport">
              <input id="cc-bport" type="number" value={ports.backend} onChange={(e) => setPorts((p) => ({ ...p, backend: e.target.value }))} className={inputCls} />
            </Field>
            <Field label="Web port" htmlFor="cc-wport">
              <input id="cc-wport" type="number" value={ports.web} onChange={(e) => setPorts((p) => ({ ...p, web: e.target.value }))} className={inputCls} />
            </Field>
            <button type="button" className={btnPrimary} disabled={busy !== ""} onClick={() => void wrap("preflight", async () => setPreflight(await getPreflight(Number(ports.backend) || 8000, Number(ports.web) || 3000)))}>
              {busy === "preflight" ? "Checking…" : "Run preflight checks"}
            </button>
          </div>
          {preflight ? (
            <ul className="mt-3 space-y-1">
              {preflight.checks.map((c: any) => (
                <li key={c.name} className="text-[11px] text-[#9A978E]">
                  <Chip tone={c.ok ? "green" : "red"}>{c.ok ? "OK" : "FAIL"}</Chip>{" "}
                  <span className="text-[#EDEDE8]">{c.name}</span> — {c.detail}
                </li>
              ))}
            </ul>
          ) : null}
          <div className="mt-3 flex flex-wrap gap-2 border-t border-[#222222] pt-3">
            <button type="button" className={btnGhost} disabled={busy !== ""} onClick={() => void downloadConfig("systemd_unit")}>systemd unit</button>
            <button type="button" className={btnGhost} disabled={busy !== ""} onClick={() => void downloadConfig("windows_service_ps1")}>Windows service (NSSM)</button>
            <button type="button" className={btnGhost} disabled={busy !== ""} onClick={() => void downloadConfig("caddyfile")}>Caddyfile (TLS)</button>
            <button type="button" className={btnGhost} disabled={busy !== ""} onClick={() => void downloadConfig("nginx_conf")}>nginx (TLS)</button>
          </div>
          <div className="mt-3 flex flex-wrap items-center gap-2">
            <button type="button" className={btnPrimary} disabled={busy !== ""} onClick={() => void wrap("backup", async () => { const r = await runBackup(); setBackupInfo(r); setMsg(`Backup created (${r.bytes} bytes).`); })}>
              {busy === "backup" ? "Backing up…" : "Run backup now"}
            </button>
            <button type="button" className={btnGhost} disabled={busy !== ""} onClick={() => void wrap("drill", async () => { const r = await runDrill(Number(ports.backend) === 8000 ? 8443 : Number(ports.backend) + 443); setDrill(r); })}>
              {busy === "drill" ? "Running drill…" : "Run install drill (incl. TLS handshake)"}
            </button>
          </div>
          {backupInfo ? <p className="mt-2 text-[11px] text-[#96C9AE]">Latest backup: {backupInfo.kind} · {backupInfo.bytes} bytes</p> : null}
          {drill ? (
            <ul className="mt-2 space-y-1">
              {drill.steps.map((s: any) => (
                <li key={s.name} className="text-[11px] text-[#9A978E]">
                  <Chip tone={s.ok ? "green" : "red"}>{s.ok ? "OK" : "FAIL"}</Chip>{" "}
                  <span className="text-[#EDEDE8]">{s.name}</span> — {s.detail}
                </li>
              ))}
            </ul>
          ) : null}
          <p className="mt-2 text-[11px] text-[#6E6B63]">
            Install drill: run preflight → run the drill (backup + real TLS handshake) → download
            configs → install services → terminate TLS at the proxy. Native processes only; nothing here runs containers.
          </p>
          <div className="mt-4 border-t border-[#222222] pt-3">
            <p className="micro-label">Data governance</p>
            <div className="mt-2 flex flex-wrap items-end gap-2">
              <Field label="Purge evidence older than (days)" htmlFor="cc-retention">
                <input id="cc-retention" type="number" min={1} value={retentionDays} onChange={(e) => setRetentionDays(e.target.value)} className={inputCls} />
              </Field>
              <button type="button" className={btnGhost} disabled={busy !== "" || !workspaceId} onClick={() => void wrap("retention", async () => { const r = await runRetention(workspaceId!, Number(retentionDays) || 90); setMsg(`Retention: deleted ${r.deleted_evidence} evidence item(s) older than ${r.days} days.`); })}>
                {busy === "retention" ? "Purging…" : "Run retention purge"}
              </button>
              <button type="button" className={btnGhost} disabled={busy !== "" || !workspaceId} onClick={() => void wrap("ws-export", async () => { const blob = await exportWorkspaceBlob(workspaceId!); downloadFile("trace-workspace-export.json", blob, "application/json"); setMsg("Workspace export downloaded."); })}>
                Export workspace (JSON)
              </button>
            </div>
            <p className="mt-1 text-[11px] text-[#6E6B63]">Purge is permanent and audited. Export captures every entity, evidence item and relationship in the active workspace.</p>
          </div>
        </ControlSection>
      </div>
      <p className="mt-4 text-[11px] text-[#6E6B63]">
        Everything above is live API state — numbers, statuses and configs come from this server, nothing is sampled.{" "}
        <button type="button" className="underline" onClick={onGoOverview}>Back to Overview</button>
      </p>
    </div>
  );
}

/* ---------- Dark web monitor (Tor-only .onion, sanitized metadata) ---------- */

function DarkWebSection({
  workspaceId,
  investigationId,
  onCollected,
}: {
  workspaceId: string | null;
  investigationId: string | null;
  onCollected: (msg: string) => void;
}) {
  const [onion, setOnion] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState<CollectResult | null>(null);
  const [ahmiaQ, setAhmiaQ] = useState("");
  const [tor, setTor] = useState<EgressInfo["tor"] | null>(null);

  useEffect(() => {
    getEgress(false)
      .then((e) => setTor(e.tor))
      .catch(() => setTor(null));
  }, []);

  async function run(e: React.FormEvent) {
    e.preventDefault();
    const target = onion.trim();
    if (!workspaceId || !target) return;
    setBusy(true);
    setError("");
    setResult(null);
    try {
      const r = await collect({
        workspace_id: workspaceId,
        investigation_id: investigationId,
        target,
      });
      setResult(r);
      onCollected(`Dark-web collection finished for “${target}” — run ${r.run_id ?? "—"}.`);
    } catch (err) {
      setError(errMsg(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section aria-label="Dark web monitor" className="mt-4 border border-[#262626] bg-[#121212] p-4">
      <div className="flex flex-wrap items-center gap-2">
        <h3 className="text-sm font-medium text-white">Dark Web Monitor</h3>
        {tor?.reachable && tor?.is_tor ? (
          <Chip tone="green">TOR · {tor.exit_ip ?? "—"}</Chip>
        ) : (
          <Chip tone="red">TOR UNREACHABLE</Chip>
        )}
      </div>
      <p className="mt-1.5 text-xs leading-snug text-[#9A978E]">
        Public <span className="tnum text-[#B8B5AC]">.onion</span> pages only, fetched exclusively
        through Tor — your IP never connects directly, and there is no fallback. TRACE stores
        sanitized text metadata and mentions; it does not download files, access marketplaces,
        or bypass authentication. If Tor is down this reports <span className="tnum text-[#B8B5AC]">tor_unreachable</span> honestly.
      </p>
      {error ? <p role="alert" className="mt-2 text-xs text-[#E5A49D]">{error}</p> : null}
      <form onSubmit={run} className="mt-3 flex flex-col gap-2 sm:flex-row sm:items-end">
        <div className="flex-1">
          <Field label="Onion URL" htmlFor="dw-onion" hint="Example: http://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion/">
            <input
              id="dw-onion"
              value={onion}
              onChange={(e) => setOnion(e.target.value)}
              placeholder="http://…onion/"
              className={inputCls}
              aria-describedby="dw-onion-hint"
            />
          </Field>
        </div>
        <button type="submit" disabled={busy || !workspaceId || !onion.trim()} className={btnPrimary}>
          {busy ? "Collecting via Tor…" : "Collect via Tor"}
        </button>
      </form>
      <div className="mt-4 border-t border-[#222222] pt-3">
        <p className="micro-label">Find .onion services via Ahmia</p>
        <div className="mt-2 flex flex-col gap-2 sm:flex-row sm:items-end">
          <div className="flex-1">
            <Field label="Ahmia search terms" htmlFor="dw-ahmia">
              <input
                id="dw-ahmia"
                value={ahmiaQ}
                onChange={(e) => setAhmiaQ(e.target.value)}
                placeholder="Search terms for .onion services…"
                className={inputCls}
              />
            </Field>
          </div>
          <a
            href={`https://ahmia.fi/search/?q=${encodeURIComponent(ahmiaQ.trim())}`}
            target="_blank"
            rel="noopener noreferrer"
            className={btnPrimary}
            aria-disabled={!ahmiaQ.trim()}
            onClick={(e) => {
              if (!ahmiaQ.trim()) e.preventDefault();
            }}
          >
            Search Ahmia ↗
          </a>
        </div>
        <p className="mt-2 text-[11px] leading-snug text-[#6E6B63]">
          This is a link-out only: TRACE does not scrape Tor search engines (including Ahmia),
          and results should be verified in Tor Browser before they are trusted or collected here.
        </p>
      </div>
      {result ? <CollectResults result={result} /> : null}
    </section>
  );
}

export function ThreatIntelView({
  workspaceId,
  investigationId,
  onCollected,
  onGoOverview,
}: {
  workspaceId: string | null;
  investigationId: string | null;
  onCollected: (msg: string) => void;
  onGoOverview: () => void;
}) {
  const [cve, setCve] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState<CollectResult | null>(null);
  const [matched, setMatched] = useState<EvidenceItem[] | null>(null);
  const [vulnEntities, setVulnEntities] = useState<any[]>([]);
  const [sources, setSources] = useState<any[] | null>(null);

  useEffect(() => {
    listSources()
      .then(setSources)
      .catch(() => setSources([]));
  }, []);

  const vulnSources = useMemo(
    () =>
      (sources ?? []).filter((s: any) =>
        /cve|nvd|kev|vulnerab|threat/i.test(String(s.id ?? s.name ?? s.source_id ?? ""))
      ),
    [sources]
  );

  async function run(e: React.FormEvent) {
    e.preventDefault();
    const id = cve.trim();
    if (!workspaceId || !id) return;
    setBusy(true);
    setError("");
    setResult(null);
    setMatched(null);
    setVulnEntities([]);
    try {
      const r = await collect({ workspace_id: workspaceId, investigation_id: investigationId, target: id });
      setResult(r);
      onCollected(`Threat-intel collection finished for “${id}” — run ${r.run_id ?? "—"}.`);
      const [evList, entR] = await Promise.allSettled([
        listEvidence({ workspace_id: workspaceId, limit: 500 }),
        listEntities({ workspace_id: workspaceId, type: "vulnerability", limit: 200 }),
      ]);
      if (evList.status === "fulfilled") {
        const needle = id.toLowerCase();
        setMatched(
          evList.value.filter((ev) => {
            try {
              return JSON.stringify(ev).toLowerCase().includes(needle);
            } catch {
              return false;
            }
          })
        );
      }
      if (entR.status === "fulfilled") {
        setVulnEntities(entR.value.list.filter((x: any) => JSON.stringify(x).toLowerCase().includes(id.toLowerCase())));
      }
    } catch (err) {
      setError(errMsg(err));
    } finally {
      setBusy(false);
    }
  }

  const kevMentioned = useMemo(() => {
    if (!matched) return false;
    return matched.some((ev) => {
      try {
        const s = JSON.stringify(ev).toLowerCase();
        return s.includes("known exploited") || /\bkev\b/.test(s) || s.includes("cisa");
      } catch {
        return false;
      }
    });
  }, [matched]);

  return (
    <div className="mx-auto w-full max-w-6xl px-4 py-5 lg:px-6">
      <PageHeader
        title="Threat Intel"
        description="Look up a CVE or vulnerability identifier. TRACE collects it through the registered sources and then shows exactly what came back — including whether any collected record mentions CISA KEV status."
      />
      <ErrorBanner message={error} />
      {!workspaceId ? (
        <EmptyState title="Select a workspace" hint="Threat-intel collection writes evidence into a workspace." action={<button type="button" onClick={onGoOverview} className={btnPrimary}>Go to Overview</button>} />
      ) : (
        <>
          <form onSubmit={run} className="flex flex-col gap-2 border border-[#262626] bg-[#121212] p-4 sm:flex-row sm:items-end">
            <div className="flex-1">
              <Field label="CVE / vulnerability identifier" htmlFor="ti-cve" hint="Example: CVE-2024-3094. The target is sent to the collect endpoint as-is.">
                <input
                  id="ti-cve"
                  value={cve}
                  onChange={(e) => setCve(e.target.value)}
                  placeholder="CVE-2024-3094"
                  className={inputCls}
                  aria-describedby="ti-cve-hint"
                />
              </Field>
            </div>
            <button type="submit" disabled={busy || !cve.trim()} className={btnPrimary}>
              <ShieldAlert size={15} aria-hidden /> {busy ? "Collecting…" : "Collect intel"}
            </button>
          </form>

          <DarkWebSection workspaceId={workspaceId} investigationId={investigationId} onCollected={onCollected} />

          <section aria-label="Source availability" className="mt-4 border border-[#262626] bg-[#121212] px-4 py-3">
            <h3 className="text-sm font-medium text-white">Source availability</h3>
            {sources === null ? (
              <p className="mt-1 text-xs text-[#9A978E]">Checking registered sources…</p>
            ) : vulnSources.length === 0 ? (
              <p className="mt-1 text-xs text-[#9A978E]">
                No CVE / NVD / KEV-named source is currently registered, so this lookup depends on
                whatever generic sources respond. Per-source results below show exactly what happened.
              </p>
            ) : (
              <ul className="mt-2 space-y-1 text-xs">
                {vulnSources.map((s: any, i: number) => (
                  <li key={String(s.id ?? s.source_id ?? i)} className="flex flex-wrap items-center gap-2">
                    <span className="text-[#EDEDE8]">{String(s.name ?? s.id ?? s.source_id)}</span>
                    <Chip tone={statusTone(s.status)}>{String(s.status ?? "unknown")}</Chip>
                  </li>
                ))}
              </ul>
            )}
          </section>

          {busy ? <Spinner label="Collecting from sources…" /> : null}
          {result ? <CollectResults result={result} /> : null}

          {matched !== null ? (
            <section aria-label="Matched evidence" className="mt-4 border border-[#262626] bg-[#121212]">
              <div className="flex flex-wrap items-center gap-2 border-b border-[#222222] px-4 py-2.5">
                <h3 className="text-sm font-medium text-white">Evidence mentioning {cve.trim()}</h3>
                <Chip tone={kevMentioned ? "red" : "neutral"}>
                  {kevMentioned ? "KEV mentioned in a collected record" : "No KEV mention in collected records"}
                </Chip>
              </div>
              {matched.length === 0 ? (
                <p className="px-4 py-4 text-xs text-[#9A978E]">
                  No stored evidence in this workspace mentions that identifier yet. If a source
                  returned records, they may not reference the CVE id verbatim — check the Evidence
                  Vault for the latest items from this run.
                </p>
              ) : (
                <ul className="divide-y divide-[#1C1C1C]">
                  {matched.slice(0, 10).map((ev, i) => (
                    <li key={evId(ev) || i} className="px-4 py-3">
                      <p className="text-xs">
                        <span className="font-medium text-[#EDEDE8]">{evSource(ev)}</span>{" "}
                        <span className="tnum text-[#6E6B63]">{fmtDate(evTimeRaw(ev))}</span>{" "}
                        <span className="tnum text-[#6E6B63]">#{shortHash(evHash(ev) || evId(ev), 10)}</span>
                      </p>
                      <p className="mt-1 whitespace-pre-wrap break-words text-xs leading-relaxed text-[#B8B5AC]">
                        {trunc(evExcerpt(ev), 600) || "—"}
                      </p>
                    </li>
                  ))}
                </ul>
              )}
              <p className="border-t border-[#222222] px-4 py-2 text-[11px] text-[#6E6B63]">
                KEV status here reflects only what collected records say. Absence of a mention is
                not a determination that a vulnerability is safe.
              </p>
            </section>
          ) : null}

          {vulnEntities.length > 0 ? (
            <section aria-label="Vulnerability entities" className="mt-4 border border-[#262626] bg-[#121212] px-4 py-3">
              <h3 className="text-sm font-medium text-white">Matching vulnerability entities</h3>
              <ul className="mt-2 space-y-1 text-xs text-[#B8B5AC]">
                {vulnEntities.map((x: any, i: number) => (
                  <li key={String(x.id ?? i)}>
                    {String(pick(x, ["label", "name"]) ?? x.id)}
                    {typeof x.confidence === "number" ? <span className="tnum text-[#9A978E]"> · {fmtConf(x.confidence)}</span> : null}
                  </li>
                ))}
              </ul>
            </section>
          ) : null}
        </>
      )}
    </div>
  );
}

/* ============================== Monitoring ============================== */

export function MonitoringView({
  workspaceId,
  investigationId,
  onGoOverview,
}: {
  workspaceId: string | null;
  investigationId: string | null;
  onGoOverview: () => void;
}) {
  const [name, setName] = useState("");
  const [target, setTarget] = useState("");
  const [frequency, setFrequency] = useState("manual");
  const [busy, setBusy] = useState(false);
  const [runBusy, setRunBusy] = useState(false);
  const [error, setError] = useState("");
  const [watches, setWatches] = useState<any[] | null>(null);
  const [watchesLoading, setWatchesLoading] = useState(true);
  const [runResult, setRunResult] = useState<string>("");
  const [alerts, setAlerts] = useState<any[] | null>(null);
  const [alertsLoading, setAlertsLoading] = useState(true);
  const [nonce, setNonce] = useState(0);

  useEffect(() => {
    if (!workspaceId) {
      setAlerts(null);
      setAlertsLoading(false);
      setWatches(null);
      setWatchesLoading(false);
      return;
    }
    let cancelled = false;
    setAlertsLoading(true);
    setWatchesLoading(true);
    listAlerts(workspaceId)
      .then((a) => !cancelled && setAlerts(a))
      .catch((e) => {
        if (!cancelled) {
          setError(errMsg(e));
          setAlerts([]);
        }
      })
      .finally(() => !cancelled && setAlertsLoading(false));
    listWatches(workspaceId)
      .then((w) => !cancelled && setWatches(w))
      .catch(() => !cancelled && setWatches([]))
      .finally(() => !cancelled && setWatchesLoading(false));
    return () => {
      cancelled = true;
    };
  }, [workspaceId, nonce]);

  async function addWatch(e: React.FormEvent) {
    e.preventDefault();
    if (!workspaceId || !target.trim()) return;
    setBusy(true);
    setError("");
    try {
      const payload: { workspace_id: string; target: string; [k: string]: any } = {
        workspace_id: workspaceId,
        target: target.trim(),
        frequency,
      };
      if (name.trim()) payload.name = name.trim();
      if (investigationId) payload.investigation_id = investigationId;
      await createWatch(payload);
      setName("");
      setTarget("");
      // Reload the workspace's watches and alerts from the API so the list
      // reflects server state (not just what this browser session created).
      setNonce((v) => v + 1);
    } catch (err) {
      setError(errMsg(err));
    } finally {
      setBusy(false);
    }
  }

  async function runChecks() {
    if (!workspaceId) return;
    setRunBusy(true);
    setError("");
    setRunResult("");
    try {
      const r = await runMonitoring({ workspace_id: workspaceId });
      setRunResult(typeof r === "string" ? r : JSON.stringify(r, null, 2));
      setNonce((v) => v + 1);
    } catch (err) {
      setError(errMsg(err));
    } finally {
      setRunBusy(false);
    }
  }

  return (
    <div className="mx-auto w-full max-w-6xl px-4 py-5 lg:px-6">
      <PageHeader title="Monitoring" description="Watch targets for changes and run checks on demand. The background scheduler re-checks every watch on its interval.">
        <button type="button" onClick={runChecks} disabled={runBusy || !workspaceId} className={btnPrimary}>
          <Play size={14} aria-hidden /> {runBusy ? "Running…" : "Run checks now"}
        </button>
      </PageHeader>
      <ErrorBanner message={error} onRetry={() => setNonce((v) => v + 1)} />
      {!workspaceId ? (
        <EmptyState title="Select a workspace" hint="Monitoring watches and alerts are scoped per workspace." action={<button type="button" onClick={onGoOverview} className={btnPrimary}>Go to Overview</button>} />
      ) : (
        <>
          <div className="grid gap-4 lg:grid-cols-5">
            <form onSubmit={addWatch} className="border border-[#262626] bg-[#121212] p-4 lg:col-span-2">
              <h3 className="text-sm font-medium text-white">Add a watch</h3>
              <div className="mt-3 space-y-3">
                <Field label="Name (optional)" htmlFor="mon-name">
                  <input id="mon-name" value={name} onChange={(e) => setName(e.target.value)} placeholder="Supplier domain watch" className={inputCls} />
                </Field>
                <Field label="Target" htmlFor="mon-target">
                  <input id="mon-target" value={target} onChange={(e) => setTarget(e.target.value)} placeholder="example.com" className={inputCls} required />
                </Field>
                <Field label="Frequency" htmlFor="mon-freq" hint="Checks run on the background schedule, or instantly with Run checks now.">
                  <select id="mon-freq" value={frequency} onChange={(e) => setFrequency(e.target.value)} className={`${selectCls} w-full`}>
                    <option value="manual">Manual (run checks)</option>
                    <option value="daily">Daily</option>
                    <option value="weekly">Weekly</option>
                    <option value="hourly">Hourly</option>
                  </select>
                </Field>
              </div>
              <button type="submit" disabled={busy || !target.trim()} className={`${btnPrimary} mt-4 w-full`}>
                {busy ? "Adding…" : "Add watch"}
              </button>
              {investigationId ? <p className="mt-2 text-[11px] text-[#9A978E]">Attached to the active investigation.</p> : null}

              <div className="mt-4 border-t border-[#222222] pt-3">
                <p className="micro-label mb-2">Watches in this workspace</p>
                {watchesLoading ? (
                  <SkeletonRows rows={2} />
                ) : !watches || watches.length === 0 ? (
                  <p className="text-[11px] text-[#6E6B63]">No watches registered in this workspace yet.</p>
                ) : (
                  <ul className="space-y-2">
                    {watches.map((w: any, i: number) => {
                      const wTarget = String(pick(w, ["target", "normalized_target"]) ?? "—");
                      return (
                        <li key={String(pick(w, ["id"]) ?? i)} className="border border-[#242424] bg-[#101010] px-2.5 py-2 text-xs">
                          <span className="break-words text-[#EDEDE8]">{wTarget}</span>
                          {pick(w, ["target_type"]) ? <Chip>{String(pick(w, ["target_type"]))}</Chip> : null}
                          {pick(w, ["created_at"]) ? (
                            <span className="tnum mt-1 block text-[10px] text-[#6E6B63]">Added {fmtDate(pick(w, ["created_at"]))}</span>
                          ) : null}
                        </li>
                      );
                    })}
                  </ul>
                )}
                <p className="mt-2 text-[10px] text-[#6E6B63]">
                  Watches in this workspace. Checks run on the background schedule, or instantly with Run checks now.
                </p>
              </div>
            </form>

            <section aria-label="Alerts" className="border border-[#262626] bg-[#121212] lg:col-span-3">
              <div className="flex items-center justify-between border-b border-[#222222] px-4 py-2.5">
                <h3 className="text-sm font-medium text-white">Alerts</h3>
                <button type="button" onClick={() => setNonce((v) => v + 1)} className={btnSmall}>
                  <RefreshCw size={12} aria-hidden /> Refresh
                </button>
              </div>
              {runResult ? (
                <pre className="max-h-40 overflow-auto border-b border-[#222222] bg-[#0D0D0D] px-4 py-2.5 text-[11px] leading-relaxed text-[#B8B5AC]" aria-label="Last run result">
                  {runResult}
                </pre>
              ) : null}
              {alertsLoading ? (
                <div className="p-4"><SkeletonRows rows={4} /></div>
              ) : !alerts || alerts.length === 0 ? (
                <p className="px-4 py-6 text-xs text-[#9A978E]">
                  No alerts returned for this workspace. Add a watch and run checks to start
                  generating them.
                </p>
              ) : (
                <ul className="divide-y divide-[#1C1C1C]">
                  {alerts.map((a: any, i: number) => {
                    const sev = pick(a, ["severity", "level", "priority"]);
                    const status = pick(a, ["status", "state", "acknowledged"]);
                    const changeType = String(pick(a, ["change_type", "type"]) ?? "");
                    const humanTitle = String(
                      pick(a, ["title", "message", "name"]) ??
                        (changeType
                          ? changeType.replace(/_/g, " ").replace(/^\w/, (c) => c.toUpperCase()).replace(/\bdns\b/i, "DNS")
                          : "Alert")
                    );
                    return (
                      <li key={String(pick(a, ["id"]) ?? i)} className="px-4 py-3 text-xs">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-[#EDEDE8]">{humanTitle}</span>
                          {sev ? <Chip tone={statusTone(sev)}>{String(sev)}</Chip> : null}
                          {status !== undefined ? <Chip>{typeof status === "boolean" ? (status ? "acknowledged" : "not acknowledged") : String(status)}</Chip> : null}
                          <span className="tnum ml-auto text-[#6E6B63]">{fmtDate(pick(a, ["created_at", "timestamp", "triggered_at"]))}</span>
                        </div>
                        {pick(a, ["target", "watch_target", "entity_label"]) ? (
                          <p className="tnum mt-1 text-[#9A978E]">Target: {String(pick(a, ["target", "watch_target", "entity_label"]))}</p>
                        ) : null}
                        {pick(a, ["new_value", "value"]) ? (
                          <p className="tnum mt-1 break-words text-[#9A978E]">
                            {pick(a, ["old_value"]) ? `${String(pick(a, ["old_value"]))} → ` : ""}
                            {String(pick(a, ["new_value", "value"]))}
                          </p>
                        ) : null}
                        {pick(a, ["details", "description"]) ? (
                          <p className="mt-1 leading-relaxed text-[#9A978E]">{stringifyVal(pick(a, ["details", "description"]))}</p>
                        ) : null}
                      </li>
                    );
                  })}
                </ul>
              )}
            </section>
          </div>
        </>
      )}
    </div>
  );
}

/* ============================== Evidence Vault ============================== */

export function EvidenceView({
  workspaceId,
  focusId,
  onClearFocus,
  onGoOverview,
  investigations = [],
}: {
  workspaceId: string | null;
  focusId: string | null;
  onClearFocus: () => void;
  onGoOverview: () => void;
  investigations?: any[];
}) {
  const [items, setItems] = useState<EvidenceItem[] | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [nonce, setNonce] = useState(0);
  const [filterText, setFilterText] = useState("");
  const [invFilter, setInvFilter] = useState("");
  const [selected, setSelected] = useState<EvidenceItem | null>(null);

  useEffect(() => {
    if (!workspaceId) {
      setItems(null);
      setLoading(false);
      return;
    }
    let cancelled = false;
    setLoading(true);
    setError("");
    listEvidence({ workspace_id: workspaceId, limit: 500 })
      .then((list) => {
        if (cancelled) return;
        setItems(list);
        if (focusId) {
          const f = list.find((ev) => evId(ev) === focusId);
          if (f) setSelected(f);
        }
      })
      .catch((e) => {
        if (!cancelled) {
          setError(errMsg(e));
          setItems([]);
        }
      })
      .finally(() => !cancelled && setLoading(false));
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [workspaceId, nonce]);

  const invTitleById = useMemo(() => {
    const m = new Map<string, string>();
    for (const inv of investigations ?? []) {
      if (inv?.id && inv?.title) m.set(String(inv.id), String(inv.title));
    }
    return m;
  }, [investigations]);

  function invTitleOf(ev: EvidenceItem): string {
    const invId = pick(ev as any, ["investigation_id", "investigation"]);
    if (!invId) return "Workspace-wide";
    return invTitleById.get(String(invId)) ?? shortHash(String(invId), 10);
  }

  const invOptions = useMemo(
    () => [...new Set((items ?? []).map((ev) => invTitleOf(ev)))].sort(),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [items, invTitleById]
  );

  const filtered = useMemo(() => {
    let list = items ?? [];
    if (invFilter) list = list.filter((ev) => invTitleOf(ev) === invFilter);
    if (filterText.trim()) {
      const needle = filterText.trim().toLowerCase();
      list = list.filter((ev) => {
        try {
          return JSON.stringify(ev).toLowerCase().includes(needle);
        } catch {
          return false;
        }
      });
    }
    return [...list].sort((a, b) => {
      const ta = new Date(evTimeRaw(a) ?? 0).getTime();
      const tb = new Date(evTimeRaw(b) ?? 0).getTime();
      return tb - ta;
    });
  }, [items, invFilter, filterText]);

  return (
    <div className="mx-auto w-full max-w-6xl px-4 py-5 lg:px-6">
      <PageHeader title="Evidence Vault" description="Collected records with their content hashes. Select any item to read the full excerpt.">
        <button type="button" onClick={() => setNonce((v) => v + 1)} className={btnGhost}>
          <RefreshCw size={14} aria-hidden /> Refresh
        </button>
      </PageHeader>
      <ErrorBanner message={error} onRetry={() => setNonce((v) => v + 1)} />
      {workspaceId ? (
        <div className="mb-4 flex flex-wrap items-center gap-2 border border-[#262626] bg-[#121212] px-3 py-2.5">
          <label htmlFor="ev-upload" className="micro-label">Upload evidence file</label>
          <input
            id="ev-upload"
            type="file"
            accept=".txt,.md,.csv,.json,.html,.pdf,.png,.jpg,.jpeg"
            className="text-xs text-[#9A978E]"
            onChange={async (e) => {
              const file = e.target.files?.[0];
              if (!file || !workspaceId) return;
              setError("");
              try {
                const r = await uploadEvidence(workspaceId, file);
                setNonce((v) => v + 1);
                setSelected(null);
                void r;
              } catch (err) {
                setError(errMsg(err));
              } finally {
                e.target.value = "";
              }
            }}
          />
          <span className="text-[11px] text-[#6E6B63]">txt/md/csv/json/html/pdf/png/jpg · max 10MB · signature-checked, never executed</span>
        </div>
      ) : null}
      {focusId ? (
        <div className="mb-4 flex flex-wrap items-center gap-2 border border-[#1E3E57] bg-[#0E1D29] px-3 py-2 text-xs text-[#BFE1FA]" role="status">
          <span>
            Showing evidence <span className="tnum">{shortHash(focusId, 18)}</span> — opened from the graph / analyst.
          </span>
          <button type="button" onClick={() => { onClearFocus(); setSelected(null); }} className={btnSmall}>
            Clear focus
          </button>
        </div>
      ) : null}
      {!workspaceId ? (
        <EmptyState title="Select a workspace" hint="Evidence is stored per workspace." action={<button type="button" onClick={onGoOverview} className={btnPrimary}>Go to Overview</button>} />
      ) : (
        <>
          <div className="mb-4 flex flex-col gap-2 sm:flex-row">
            <label htmlFor="ev-filter" className="sr-only">Filter evidence</label>
            <input id="ev-filter" value={filterText} onChange={(e) => setFilterText(e.target.value)} placeholder="Filter by hash, source or content…" className={`${inputCls} flex-1`} />
            <label htmlFor="ev-inv" className="sr-only">Investigation filter</label>
            <select id="ev-inv" value={invFilter} onChange={(e) => setInvFilter(e.target.value)} className={selectCls}>
              <option value="">All investigations</option>
              {invOptions.map((x) => (
                <option key={x} value={x}>{trunc(x, 36)}</option>
              ))}
            </select>
          </div>

          <div className="grid gap-4 lg:grid-cols-5">
            <div className="lg:col-span-3">
              {loading ? (
                <SkeletonRows rows={7} />
              ) : filtered.length === 0 ? (
                <EmptyState
                  title={items && items.length ? "No evidence matches the filters" : "No evidence collected yet"}
                  hint={
                    items && items.length
                      ? "Clear the text filter or pick a different investigation."
                      : "Run a collection from Overview — for example example.com — and records will land here with hashes."
                  }
                />
              ) : (
                <>
                  <p className="tnum mb-2 text-[11px] text-[#9A978E]">{filtered.length} item{filtered.length === 1 ? "" : "s"}</p>
                  <div className="overflow-x-auto border border-[#262626] bg-[#121212]">
                    <table className="w-full border-collapse text-xs">
                      <thead>
                        <tr className="border-b border-[#262626] text-left text-[#9A978E]">
                          <th className="px-3 py-2 font-medium">Title</th>
                          <th className="px-3 py-2 font-medium">Source</th>
                          <th className="px-3 py-2 font-medium">Collected</th>
                          <th className="hidden px-3 py-2 font-medium md:table-cell">Investigation</th>
                          <th className="hidden px-3 py-2 font-medium 2xl:table-cell">Hash</th>
                        </tr>
                      </thead>
                      <tbody>
                        {filtered.map((ev, i) => {
                          const id = evId(ev);
                          const isSel = selected && id && evId(selected) === id;
                          const isFocus = focusId && id === focusId;
                          return (
                            <tr
                              key={id || i}
                              onClick={() => setSelected(ev)}
                              tabIndex={0}
                              onKeyDown={(e) => e.key === "Enter" && setSelected(ev)}
                              className={`cursor-pointer border-b border-[#1C1C1C] hover:bg-[#161616] ${isFocus || isSel ? "bg-[#101823] shadow-[inset_2px_0_0_#1E9BF0]" : ""}`}
                              aria-label={`Open evidence ${shortHash(evHash(ev) || id, 12)} from ${evSource(ev)}`}
                            >
                              <td className="max-w-[200px] truncate px-3 py-2 text-[#EDEDE8]" title={String((ev as any).title ?? "")}>{String((ev as any).title ?? evSource(ev))}</td>
                              <td className="px-3 py-2 text-[#9A978E]">{evSource(ev)}</td>
                              <td className="tnum whitespace-nowrap px-3 py-2 text-[#9A978E]">{fmtDate(evTimeRaw(ev))}</td>
                              <td className="hidden max-w-[230px] truncate px-3 py-2 text-[#9A978E] md:table-cell" title={invTitleOf(ev)}>{trunc(invTitleOf(ev), 36)}</td>
                              <td className="tnum hidden px-3 py-2 text-[#5E5B54] 2xl:table-cell" title={evHash(ev) || id}>#{shortHash(evHash(ev) || id, 10)}</td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                </>
              )}
            </div>
            <div className="lg:col-span-2">
              {selected ? (
                <section aria-label="Evidence detail" className="border border-[#262626] bg-[#121212] p-4">
                  <p className="micro-label">Evidence item</p>
                  <h3 className="mt-1 break-words text-sm font-semibold text-white">{String((selected as any).title ?? evSource(selected))}</h3>
                  <p className="tnum mt-1 text-[10px] text-[#6E6B63]" title={evHash(selected) || evId(selected) || ""}>
                    SHA-256 {shortHash(evHash(selected) || evId(selected) || "—", 18)}
                  </p>
                  <div className="mt-3">
                    <AttrMini
                      obj={{
                        source: evSource(selected),
                        collected_at: fmtDate(evTimeRaw(selected)),
                        investigation: invTitleOf(selected),
                        id: evId(selected),
                      }}
                      exclude={[]}
                    />
                  </div>
                  <p className="micro-label mt-4 mb-1.5">Excerpt / content</p>
                  <div className="max-h-80 overflow-auto whitespace-pre-wrap break-words border border-[#242424] bg-[#0D0D0D] p-3 text-xs leading-relaxed text-[#D8D5CC]">
                    {evExcerpt(selected) || "This record carries no readable excerpt field."}
                  </div>
                  <div className="mt-3 flex justify-end">
                    <button
                      type="button"
                      className={btnGhost}
                      onClick={async () => {
                        if (!window.confirm("Permanently delete this evidence item? This is recorded in the audit log.")) return;
                        try {
                          await deleteEvidence(evId(selected));
                          setSelected(null);
                          setNonce((v) => v + 1);
                        } catch (err) {
                          setError(errMsg(err));
                        }
                      }}
                    >
                      Delete this evidence
                    </button>
                  </div>
                  <p className="micro-label mt-4 mb-1.5">Full record (as returned)</p>
                  <pre className="max-h-64 overflow-auto whitespace-pre-wrap break-words border border-[#242424] bg-[#0D0D0D] p-3 text-[10px] leading-relaxed text-[#9A978E]">
                    {JSON.stringify(selected, null, 2)}
                  </pre>
                </section>
              ) : (
                <EmptyState title="Select an evidence item" hint="Click a row to read its excerpt and full record." />
              )}
            </div>
          </div>
        </>
      )}
    </div>
  );
}

/* ============================== AI Analyst ============================== */

interface ChatTurn {
  question: string;
  answer: string;
  mode?: string;
  provider?: string;
  citations: string[];
  insufficient: boolean;
  error?: string;
  collected?: { target: string; evidence_count: number } | null;
}

export function CopilotView({
  workspaceId,
  investigationId,
  investigations,
  onInvestigationChange,
  onOpenEvidence,
  onGoOverview,
}: {
  workspaceId: string | null;
  investigationId: string | null;
  investigations: any[];
  onInvestigationChange: (id: string | null) => void;
  onOpenEvidence: (id: string) => void;
  onGoOverview: () => void;
}) {
  const [question, setQuestion] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [turns, setTurns] = useState<ChatTurn[]>([]);
  const [evidenceTitles, setEvidenceTitles] = useState<Record<string, string>>({});

  useEffect(() => {
    if (!workspaceId) return;
    let cancelled = false;
    listEvidence({ workspace_id: workspaceId, limit: 500 })
      .then((list) => {
        if (cancelled) return;
        const map: Record<string, string> = {};
        for (const ev of list) {
          map[evId(ev)] = String(ev.title ?? evSource(ev) ?? evId(ev));
        }
        setEvidenceTitles(map);
      })
      .catch(() => {
        /* titles are a display nicety; chips fall back to short hashes */
      });
    return () => {
      cancelled = true;
    };
  }, [workspaceId]);

  async function ask(e: React.FormEvent) {
    e.preventDefault();
    if (!workspaceId || !question.trim() || busy) return;
    const q = question.trim();
    setBusy(true);
    setError("");
    try {
      const r = await copilotAsk({ workspace_id: workspaceId, investigation_id: investigationId, question: q });
      const citationsRaw = Array.isArray(r?.citations) ? r.citations : [];
      const _citIds = citationsRaw.map((c: any) =>
        String(typeof c === "object" ? c?.id ?? c?.evidence_id ?? "" : c));
      const _citIndex = new Map(_citIds.map((id: string, i: number) => [id, i + 1]));
      const cleanAnswer = String(r?.answer ?? r?.response ?? r?.text ?? "")
        .split(/\n\s*CITATIONS:[\s\S]*$/)[0]
        // Inline [evidence:<hex>] refs -> numbered [n] matching the chips below.
        .replace(/\[evidence:([0-9a-fA-F-]{8,})\]/g, (_m, id) => {
          const n = _citIndex.get(String(id));
          return n ? `[${n}]` : "";
        })
        .trim();
      setTurns((t) => [
        {
          question: q,
          answer: cleanAnswer,
          mode: r?.mode ? String(r.mode) : undefined,
          provider: r?.provider ? String(r.provider) : undefined,
          citations: citationsRaw.map((c: any) => String(typeof c === "object" ? c?.id ?? c?.evidence_id ?? JSON.stringify(c) : c)),
          insufficient: Boolean(r?.insufficient_evidence),
          collected: r?.collected
            ? {
                target: String(r.collected.target ?? ""),
                evidence_count: Number(r.collected.evidence_count ?? 0),
              }
            : null,
        },
        ...t,
      ]);
      setQuestion("");
    } catch (err) {
      setError(errMsg(err));
      setTurns((t) => [{ question: q, answer: "", citations: [], insufficient: false, error: errMsg(err) }, ...t]);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="mx-auto w-full max-w-4xl px-4 py-5 lg:px-6">
      <PageHeader
        title="AI Analyst"
        description="Ask about a person, company or domain. If TRACE has no evidence on it yet, the analyst researches it first (real collection, possibly 1–2 minutes), then answers citing the evidence. Click a citation to open that record."
      />
      <ErrorBanner message={error} />
      {!workspaceId ? (
        <EmptyState title="Select a workspace first" hint="The analyst answers from evidence in one workspace. Create or pick a workspace in Overview." action={<button type="button" onClick={onGoOverview} className={btnPrimary}>Go to Overview</button>} />
      ) : (
        <>
          <label htmlFor="cop-inv" className="micro-label mb-1.5 block">
            Investigation context
          </label>
          <select
            id="cop-inv"
            value={investigationId ?? ""}
            onChange={(e) => onInvestigationChange(e.target.value || null)}
            className={`${selectCls} w-full max-w-md`}
          >
            <option value="">Workspace-wide (all evidence)</option>
            {investigations.map((inv: any) => (
              <option key={String(inv.id)} value={String(inv.id)}>
                {String(inv.title ?? inv.name ?? inv.id)}
              </option>
            ))}
          </select>

          <form onSubmit={ask} className="mt-4 border border-[#262626] bg-[#121212] p-4">
            <label htmlFor="cop-q" className="micro-label block">
              Question
            </label>
            <textarea
              id="cop-q"
              value={question}
              onChange={(e) => setQuestion(e.target.value)}
              placeholder="e.g. Start the OSINT against Jane Doe — or ask: what infrastructure is linked to example.com?"
              rows={3}
              className="mt-1.5 w-full border border-[#2A2A2A] bg-[#101010] px-3 py-2 text-sm text-[#EDEDE8] placeholder:text-[#5E5B54] focus:border-[#1E9BF0] focus:outline-none"
            />
            <div className="mt-3 flex flex-wrap items-center gap-2">
              <button type="submit" disabled={busy || !question.trim()} className={btnPrimary}>
                {busy ? "Asking…" : "Ask analyst"}
              </button>
              <span className="text-[11px] text-[#6E6B63]">
                {investigationId ? "Scoped to the selected investigation." : "Scoped to the whole workspace."} If evidence is thin, the analyst says so.
              </span>
            </div>
          </form>

          {busy ? <Spinner label="Analyst is reading evidence…" /> : null}

          {turns.length === 0 && !busy ? (
            <div className="mt-4">
              <EmptyState
                title="No questions asked yet"
                hint="Collect some evidence first (Overview → Collect), then ask things like “What infrastructure is linked to example.com?”"
              />
            </div>
          ) : (
            <div className="mt-4 space-y-4">
              {turns.map((t, i) => (
                <article key={i} className="border border-[#262626] bg-[#121212] p-4">
                  <p className="text-sm text-white">
                    <span className="micro-label mr-2">You</span>
                    {t.question}
                  </p>
                  {t.error ? (
                    <p role="alert" className="mt-3 text-xs text-[#E5A49D]">The analyst request failed: {t.error}</p>
                  ) : (
                    <>
                      <div className="mt-2.5 flex flex-wrap gap-1.5">
                        {t.insufficient ? <Chip tone="olive">insufficient evidence</Chip> : null}
                        {t.collected ? (
                          <Chip tone="green">
                            researched “{t.collected.target}” first — {t.collected.evidence_count} new evidence item(s)
                          </Chip>
                        ) : null}
                      </div>
                      {t.insufficient ? (
                        <p role="status" className="mt-2.5 border border-[#4A4224] bg-[#1D1A0E] px-3 py-2 text-xs text-[#D8C77E]">
                          The analyst reports insufficient evidence for this question. Treat the answer
                          as provisional and collect more targeted evidence.
                        </p>
                      ) : null}
                      <p className="mt-3 whitespace-pre-wrap break-words text-sm leading-relaxed text-[#D8D5CC]">
                        {t.answer || "The analyst returned an empty answer."}
                      </p>
                      {t.citations.length ? (
                        <div className="mt-3 border-t border-[#222222] pt-2.5">
                          <p className="micro-label mb-1.5">Citations</p>
                          <div className="flex flex-wrap gap-1.5">
                            {t.citations.map((c, ci) => (
                              <button
                                key={`${c}-${ci}`}
                                type="button"
                                onClick={() => onOpenEvidence(c)}
                                className="tnum border border-[#1E3E57] bg-[#0E1D29] px-2 py-1 text-[11px] text-[#7FC4F5] hover:bg-[#12293C]"
                                title={`Open evidence: ${evidenceTitles[c] ?? c}`}
                              >
                                {evidenceTitles[c] ? `${ci + 1}. ${trunc(evidenceTitles[c], 52)}` : shortHash(c, 16)}
                              </button>
                            ))}
                          </div>
                        </div>
                      ) : (
                        <p className="mt-3 text-[11px] text-[#6E6B63]">No citations were returned with this answer.</p>
                      )}
                    </>
                  )}
                </article>
              ))}
            </div>
          )}
        </>
      )}
    </div>
  );
}

/* ============================== Reports ============================== */

/* ---------- Persisted report authoring ---------- */

function PersistedReports({
  workspaceId,
  investigations,
}: {
  workspaceId: string | null;
  investigations: any[];
}) {
  const [reports, setReports] = useState<any[]>([]);
  const [title, setTitle] = useState("");
  const [body, setBody] = useState("");
  const [status, setStatus] = useState("draft");
  const [linkInv, setLinkInv] = useState("");
  const [editingId, setEditingId] = useState("");
  const [versions, setVersions] = useState<any[]>([]);
  const [busy, setBusy] = useState("");
  const [msg, setMsg] = useState("");
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    if (!workspaceId) return;
    try {
      setReports(await listPersistedReports(workspaceId));
    } catch (e) {
      setError(errMsg(e));
    }
  }, [workspaceId]);

  useEffect(() => {
    void load();
  }, [load]);

  async function save() {
    if (!workspaceId || !title.trim()) return;
    setBusy("save");
    setError("");
    try {
      if (editingId) {
        const r = await patchPersistedReport(editingId, { title: title.trim(), body, status });
        setMsg(`Saved version ${r.version}.`);
      } else {
        const r = await createPersistedReport({
          workspace_id: workspaceId,
          investigation_id: linkInv || null,
          title: title.trim(),
          body,
          status,
        });
        setEditingId(r.id);
        setMsg("Report created (version 1). Every save adds a version.");
      }
      await load();
      if (editingId) setVersions(await listReportVersions(editingId));
    } catch (e) {
      setError(errMsg(e));
    } finally {
      setBusy("");
    }
  }

  async function open(r: any) {
    setEditingId(r.id);
    setTitle(r.title);
    setBody(r.body ?? "");
    setStatus(r.status ?? "draft");
    setVersions(await listReportVersions(r.id).catch(() => []));
  }

  async function dl(id: string, format: "json" | "pdf") {
    setBusy(`dl-${format}`);
    try {
      const blob = await exportPersistedReportBlob(id, format);
      downloadFile(`trace-persisted-report.${format}`, blob, format === "pdf" ? "application/pdf" : "application/json");
    } catch (e) {
      setError(errMsg(e));
    } finally {
      setBusy("");
    }
  }

  return (
    <section aria-label="Persisted reports" className="mb-4 border border-[#262626] bg-[#121212] p-4">
      <h3 className="text-sm font-medium text-white">Persisted reports (authored, versioned)</h3>
      <p className="mt-1 text-xs text-[#9A978E]">
        Write the analyst narrative once; every save snapshots a new version. Export the persisted
        report as JSON or PDF — separate from the raw investigation bundle below.
      </p>
      <ErrorBanner message={error} />
      {msg ? <p role="status" className="mt-2 text-xs text-[#96C9AE]">{msg}</p> : null}
      <div className="mt-3 grid gap-3 lg:grid-cols-5">
        <div className="lg:col-span-3">
          <Field label="Title" htmlFor="pr-title">
            <input id="pr-title" value={title} onChange={(e) => setTitle(e.target.value)} placeholder="Q4 surface review" className={inputCls} />
          </Field>
          <label className="micro-label mt-3 block" htmlFor="pr-body">Body</label>
          <textarea
            id="pr-body"
            value={body}
            onChange={(e) => setBody(e.target.value)}
            rows={6}
            placeholder="Findings, evidence references, confidence and limitations…"
            className={`${inputCls} mt-1.5 w-full`}
          />
          <div className="mt-3 flex flex-wrap items-end gap-2">
            <Field label="Status" htmlFor="pr-status">
              <select id="pr-status" value={status} onChange={(e) => setStatus(e.target.value)} className={`${selectCls} w-full`}>
                <option value="draft">draft</option>
                <option value="final">final</option>
              </select>
            </Field>
            <Field label="Linked investigation (optional)" htmlFor="pr-inv">
              <select id="pr-inv" value={linkInv} onChange={(e) => setLinkInv(e.target.value)} className={`${selectCls} w-full`} disabled={Boolean(editingId)}>
                <option value="">None</option>
                {investigations.map((inv: any) => (
                  <option key={String(inv.id)} value={String(inv.id)}>{String(inv.title ?? inv.id)}</option>
                ))}
              </select>
            </Field>
            <button type="button" className={btnPrimary} disabled={busy !== "" || !title.trim()} onClick={() => void save()}>
              {busy === "save" ? "Saving…" : editingId ? "Save new version" : "Create report"}
            </button>
            {editingId ? (
              <button type="button" className={btnGhost} onClick={() => { setEditingId(""); setTitle(""); setBody(""); setVersions([]); }}>
                New report
              </button>
            ) : null}
          </div>
          {versions.length ? (
            <p className="mt-2 text-[11px] text-[#6E6B63]">
              Versions: {versions.map((v: any) => `v${v.version} (${v.status}, ${fmtDate(v.created_at)})`).join(" · ")}
            </p>
          ) : null}
        </div>
        <div className="lg:col-span-2">
          <p className="micro-label">Saved reports</p>
          <ul className="mt-2 divide-y divide-[#1C1C1C]">
            {reports.map((r: any) => (
              <li key={r.id} className="flex items-center gap-2 py-2">
                <button type="button" onClick={() => void open(r)} className="min-w-0 flex-1 text-left">
                  <span className="block truncate text-xs text-[#EDEDE8]">{r.title}</span>
                  <span className="text-[10px] text-[#6E6B63]">v{r.version} · {r.status} · {fmtDate(r.updated_at)}</span>
                </button>
                <button type="button" className={btnSmall} disabled={busy !== ""} onClick={() => void dl(r.id, "json")}>JSON</button>
                <button type="button" className={btnSmall} disabled={busy !== ""} onClick={() => void dl(r.id, "pdf")}>PDF</button>
              </li>
            ))}
            {reports.length === 0 ? <li className="py-2 text-xs text-[#9A978E]">No persisted reports yet.</li> : null}
          </ul>
        </div>
      </div>
    </section>
  );
}

export function ReportsView({
  workspaceId,
  investigations,
  onGoOverview,
}: {
  workspaceId: string | null;
  investigations: any[];
  onGoOverview: () => void;
}) {
  const [invId, setInvId] = useState("");
  const [reportId, setReportId] = useState("");
  const [summary, setSummary] = useState<{ evidence: EvidenceItem[]; inv: any | null } | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [exportBusy, setExportBusy] = useState("");
  const [exportMsg, setExportMsg] = useState("");

  useEffect(() => {
    if (!invId) setReportId("");
  }, [invId]);

  async function loadSummary() {
    if (!workspaceId || !invId) return;
    setLoading(true);
    setError("");
    try {
      const ev = await listEvidence({ workspace_id: workspaceId, investigation_id: invId, limit: 500 });
      setSummary({ evidence: ev, inv: investigations.find((x) => String(x.id) === invId) ?? null });
    } catch (e) {
      setError(errMsg(e));
      setSummary(null);
    } finally {
      setLoading(false);
    }
  }

  async function doExport(format: "json" | "csv" | "html" | "pdf") {
    const id = (reportId || invId).trim();
    if (!id) return;
    setExportBusy(format);
    setExportMsg("");
    setError("");
    try {
      const blob = await exportReportBlob(id, format);
      const mime = format === "json" ? "application/json" : format === "csv" ? "text/csv" : format === "pdf" ? "application/pdf" : "text/html";
      downloadFile(`trace-report-${id.slice(0, 12)}.${format}`, blob.type ? blob : new Blob([blob], { type: mime }), mime);
      setExportMsg(`Exported report ${id} as ${format.toUpperCase()} (${blob.size} bytes).`);
    } catch (e) {
      setError(errMsg(e));
    } finally {
      setExportBusy("");
    }
  }

  const effectiveId = (reportId || invId).trim();

  return (
    <div className="mx-auto w-full max-w-6xl px-4 py-5 lg:px-6">
      <PageHeader title="Reports" description="Author persisted, versioned reports and export them (JSON/PDF), or export a raw investigation bundle (JSON/CSV/HTML/PDF) and preview its evidence timeline." />
      <ErrorBanner message={error} />
      <PersistedReports workspaceId={workspaceId} investigations={investigations} />
      {!workspaceId ? (
        <EmptyState title="Select a workspace" hint="Reports are built from investigations in a workspace." action={<button type="button" onClick={onGoOverview} className={btnPrimary}>Go to Overview</button>} />
      ) : investigations.length === 0 ? (
        <EmptyState title="No investigations to report on" hint="Create an investigation first (Investigations view), collect evidence into it, then export here." />
      ) : (
        <>
          <section aria-label="Report selection" className="border border-[#262626] bg-[#121212] p-4">
            <div className="grid gap-3 md:grid-cols-3">
              <Field label="Investigation" htmlFor="rep-inv">
                <select id="rep-inv" value={invId} onChange={(e) => setInvId(e.target.value)} className={`${selectCls} w-full`}>
                  <option value="">Select an investigation…</option>
                  {investigations.map((inv: any) => (
                    <option key={String(inv.id)} value={String(inv.id)}>
                      {String(inv.title ?? inv.name ?? inv.id)}
                    </option>
                  ))}
                </select>
              </Field>
              <Field label="Report id override" htmlFor="rep-id" hint="Defaults to the investigation id. Override if your deployment issues separate report ids.">
                <input
                  id="rep-id"
                  value={reportId}
                  onChange={(e) => setReportId(e.target.value)}
                  placeholder={invId || "report id"}
                  className={inputCls}
                />
              </Field>
              <div className="flex items-end gap-2">
                <button type="button" onClick={loadSummary} disabled={!invId || loading} className={btnGhost}>
                  {loading ? "Loading…" : "Load preview"}
                </button>
              </div>
            </div>

            <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-[#222222] pt-3.5">
              <span className="micro-label mr-1">Export</span>
              {(["json", "csv", "html", "pdf"] as const).map((f) => (
                <button key={f} type="button" disabled={!effectiveId || exportBusy !== ""} onClick={() => doExport(f)} className={btnSmall}>
                  <Download size={13} aria-hidden /> {f.toUpperCase()}
                  {exportBusy === f ? "…" : ""}
                </button>
              ))}
              <span className="text-[11px] text-[#6E6B63]">
                {effectiveId ? <>GET /reports/{trunc(effectiveId, 28)}/export?format=…</> : "Pick an investigation to enable exports."}
              </span>
            </div>
            {exportMsg ? <p role="status" className="mt-2 text-xs text-[#96C9AE]">{exportMsg}</p> : null}
          </section>

          {loading ? <Spinner label="Loading report preview…" /> : null}

          {summary ? (
            <div className="mt-4 grid gap-4 lg:grid-cols-3">
              <section aria-label="Summary" className="border border-[#262626] bg-[#121212] p-4">
                <h3 className="text-sm font-medium text-white">{String(summary.inv?.title ?? summary.inv?.name ?? invId)}</h3>
                <div className="mt-3 space-y-2">
                  <StatCard label="Evidence items" value={summary.evidence.length} sub="in this investigation" />
                  <StatCard
                    label="Sources represented"
                    value={new Set(summary.evidence.map((e) => evSource(e))).size}
                    sub="distinct source ids in evidence"
                  />
                </div>
                {summary.inv?.status ? (
                  <p className="mt-3 text-xs text-[#9A978E]">Status: <span className="text-[#EDEDE8]">{String(summary.inv.status)}</span></p>
                ) : null}
                {Array.isArray(summary.inv?.targets) && summary.inv.targets.length ? (
                  <p className="mt-1 text-xs text-[#9A978E]">Targets: <span className="tnum text-[#B8B5AC]">{summary.inv.targets.map((t: any) => String(typeof t === "object" ? t?.value ?? t?.target ?? "" : t)).filter(Boolean).join(", ")}</span></p>
                ) : null}
              </section>
              <section aria-label="Evidence timeline" className="border border-[#262626] bg-[#121212] lg:col-span-2">
                <div className="border-b border-[#222222] px-4 py-2.5">
                  <h3 className="text-sm font-medium text-white">Evidence timeline</h3>
                </div>
                {summary.evidence.length === 0 ? (
                  <p className="px-4 py-5 text-xs text-[#9A978E]">No evidence filed under this investigation yet.</p>
                ) : (
                  <ul className="divide-y divide-[#1C1C1C]">
                    {timelineRows([], summary.evidence, 25).map((e, i) => (
                      <li key={e.key + i} className="flex flex-wrap items-baseline gap-x-3 px-4 py-2 text-xs">
                        <span className="tnum text-[#D8C77E]">{fmtDate(e.time)}</span>
                        <span className="text-[#EDEDE8]">{e.sub ?? e.label}</span>
                        <span className="min-w-0 flex-1 truncate text-[#9A978E]">{trunc(e.label, 80)}</span>
                      </li>
                    ))}
                  </ul>
                )}
              </section>
            </div>
          ) : null}
        </>
      )}
    </div>
  );
}

/* ============================== Sources ============================== */

export function SourcesView() {
  const [sources, setSources] = useState<any[] | null>(null);
  const [error, setError] = useState("");
  const [health, setHealth] = useState<{ ok: boolean; detail?: string } | null>(null);
  const [nonce, setNonce] = useState(0);

  useEffect(() => {
    let cancelled = false;
    setSources(null);
    checkHealth().then((h) => !cancelled && setHealth(h));
    listSources()
      .then((s) => !cancelled && setSources(s))
      .catch((e) => {
        if (!cancelled) {
          setError(errMsg(e));
          setSources([]);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [nonce]);

  return (
    <div className="mx-auto w-full max-w-6xl px-4 py-5 lg:px-6">
      <PageHeader title="Sources" description="The collector registry as reported by the API — status, coverage and last-success fields exactly as stored.">
        <StatusDot ok={health === null ? null : health.ok} label={health === null ? "API …" : health.ok ? "API healthy" : `API unreachable${health.detail ? ` (${health.detail})` : ""}`} />
        <button type="button" onClick={() => setNonce((v) => v + 1)} className={btnGhost}>
          <RefreshCw size={14} aria-hidden /> Refresh
        </button>
      </PageHeader>
      <ErrorBanner message={error} onRetry={() => setNonce((v) => v + 1)} />
      <div className="mb-5">
        <EgressPanel />
      </div>
      {sources === null ? (
        <Spinner label="Loading source registry…" />
      ) : sources.length === 0 ? (
        <EmptyState
          title={error ? "Could not load sources" : "No sources registered"}
          hint={
            error
              ? "The registry request failed — see the error above. Collections will surface the same problem per-source."
              : "The API reports an empty registry. Collections attempted from Overview will show per-source errors until sources are registered server-side."
          }
        />
      ) : (
        <div className="overflow-x-auto border border-[#262626] bg-[#121212]">
          <table className="w-full border-collapse text-xs">
            <thead>
              <tr className="border-b border-[#262626] text-left text-[#9A978E]">
                <th className="px-3 py-2 font-medium">Source</th>
                <th className="px-3 py-2 font-medium">Status</th>
                <th className="px-3 py-2 font-medium">Coverage</th>
                <th className="px-3 py-2 font-medium">Last success</th>
                <th className="hidden px-3 py-2 font-medium lg:table-cell">Types</th>
              </tr>
            </thead>
            <tbody>
              {sources.map((s: any, i: number) => {
                const name = String(pick(s, ["name", "id", "source_id", "label"]) ?? `Source ${i + 1}`);
                const status = pick(s, ["status", "state", "health"]);
                const coverage = pick(s, ["coverage", "description", "capabilities", "summary"]);
                const lastOk = pick(s, ["last_success", "last_success_at", "last_run_at", "last_collected_at", "last_seen"]);
                const types = pick(s, ["entity_types", "types", "record_types"]);
                return (
                  <tr key={name + i} className="border-b border-[#1C1C1C] last:border-0 hover:bg-[#161616]">
                    <td className="px-3 py-2.5 text-[#EDEDE8]">{name}</td>
                    <td className="px-3 py-2.5">{status !== undefined ? <Chip tone={statusTone(status)}>{String(status)}</Chip> : <span className="text-[#6E6B63]">not reported</span>}</td>
                    <td className="max-w-[320px] px-3 py-2.5 text-[#9A978E]">{coverage !== undefined ? stringifyVal(coverage) : "—"}</td>
                    <td className="tnum px-3 py-2.5 text-[#9A978E]">{lastOk !== undefined ? fmtDate(lastOk) : "—"}</td>
                    <td className="hidden max-w-[220px] truncate px-3 py-2.5 text-[#9A978E] lg:table-cell">{types !== undefined ? stringifyVal(types) : "—"}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

/* ============================== Audit ============================== */

export function AuditView({
  workspaceId,
  onGoOverview,
}: {
  workspaceId: string | null;
  onGoOverview: () => void;
}) {
  const [rows, setRows] = useState<any[] | null>(null);
  const [error, setError] = useState("");
  const [nonce, setNonce] = useState(0);
  const [selected, setSelected] = useState<any | null>(null);

  useEffect(() => {
    if (!workspaceId) {
      setRows(null);
      return;
    }
    let cancelled = false;
    setRows(null);
    listAudit(workspaceId)
      .then((r) => !cancelled && setRows(r))
      .catch((e) => {
        if (!cancelled) {
          setError(errMsg(e));
          setRows([]);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [workspaceId, nonce]);

  return (
    <div className="mx-auto w-full max-w-6xl px-4 py-5 lg:px-6">
      <PageHeader title="Audit trail" description="Hash-chained audit events for this workspace, exactly as reported. Select a row to inspect the full event payload.">
        <button type="button" onClick={() => setNonce((v) => v + 1)} className={btnGhost}>
          <RefreshCw size={14} aria-hidden /> Refresh
        </button>
      </PageHeader>
      <ErrorBanner message={error} onRetry={() => setNonce((v) => v + 1)} />
      {!workspaceId ? (
        <EmptyState title="Select a workspace" hint="Audit events are scoped per workspace." action={<button type="button" onClick={onGoOverview} className={btnPrimary}>Go to Overview</button>} />
      ) : rows === null ? (
        <Spinner label="Loading audit events…" />
      ) : rows.length === 0 ? (
        <EmptyState title="No audit events returned" hint="Events for this workspace will appear here as actions are recorded server-side." />
      ) : (
        <div className="grid gap-4 lg:grid-cols-5">
          <div className="overflow-x-auto border border-[#262626] bg-[#121212] lg:col-span-3">
            <table className="w-full border-collapse text-xs">
              <thead>
                <tr className="border-b border-[#262626] text-left text-[#9A978E]">
                  <th className="px-3 py-2 font-medium">Time</th>
                  <th className="px-3 py-2 font-medium">Actor</th>
                  <th className="px-3 py-2 font-medium">Event</th>
                  <th className="px-3 py-2 font-medium">Hash</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((r: any, i: number) => (
                  <tr
                    key={String(pick(r, ["id"]) ?? i)}
                    onClick={() => setSelected(r)}
                    tabIndex={0}
                    onKeyDown={(e) => e.key === "Enter" && setSelected(r)}
                    className={`cursor-pointer border-b border-[#1C1C1C] hover:bg-[#161616] ${selected === r ? "bg-[#101823]" : ""}`}
                    aria-label={`Inspect audit event ${String(pick(r, ["action", "event", "type"]) ?? i)}`}
                  >
                    <td className="tnum whitespace-nowrap px-3 py-2 text-[#9A978E]">{fmtDate(pick(r, ["created_at", "timestamp", "time"]))}</td>
                    <td className="max-w-[160px] truncate px-3 py-2 text-[#EDEDE8]">{String(pick(r, ["actor", "user", "actor_id", "user_id"]) ?? "—")}</td>
                    <td className="px-3 py-2 text-[#B8B5AC]">{String(pick(r, ["action", "event", "event_type", "type"]) ?? "—")}</td>
                    <td className="tnum px-3 py-2 text-[#BFE1FA]">#{shortHash(pick(r, ["hash", "event_hash", "digest"]), 10)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="lg:col-span-2">
            {selected ? (
              <section aria-label="Audit event detail" className="border border-[#262626] bg-[#121212] p-4">
                <p className="micro-label">Event payload</p>
                <div className="mt-2">
                  <AttrMini
                    obj={{
                      time: fmtDate(pick(selected, ["created_at", "timestamp", "time"])),
                      actor: pick(selected, ["actor", "user", "actor_id", "user_id"]),
                      event: pick(selected, ["action", "event", "event_type", "type"]),
                      hash: pick(selected, ["hash", "event_hash", "digest"]),
                      previous_hash: pick(selected, ["prev_hash", "previous_hash", "parent_hash"]),
                    }}
                    exclude={[]}
                  />
                </div>
                <pre className="mt-3 max-h-72 overflow-auto whitespace-pre-wrap break-words border border-[#242424] bg-[#0D0D0D] p-3 text-[10px] leading-relaxed text-[#9A978E]">
                  {JSON.stringify(selected, null, 2)}
                </pre>
                <p className="mt-2 text-[10px] text-[#6E6B63]">Chain fields are displayed as reported by the API; this view does not independently verify the chain.</p>
              </section>
            ) : (
              <EmptyState title="Select an event" hint="Hash and previous-hash values are shown truncated in the table and in full here." />
            )}
          </div>
        </div>
      )}
    </div>
  );
}
