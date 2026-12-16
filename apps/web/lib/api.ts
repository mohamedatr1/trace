/* TRACE API client — plain fetch with HttpOnly cookie sessions (legacy bearer fallback).
   Base URL: NEXT_PUBLIC_API_URL (default http://localhost:8000) */

export const TOKEN_KEY = "trace_token";
export const USER_KEY = "trace_user";

export function apiBase(): string {
  const raw = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";
  return raw.replace(/\/+$/, "");
}

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

let _memToken: string | null = null;

export function getToken(): string | null {
  if (_memToken) return _memToken;
  if (typeof window === "undefined") return null;
  try {
    // Legacy fallback for tokens stored by older builds; new logins rely on
    // the HttpOnly cookie and are kept in memory only.
    return window.localStorage.getItem(TOKEN_KEY);
  } catch {
    return null;
  }
}

export function setToken(token: string | null, user?: unknown) {
  _memToken = token && token !== "cookie" ? token : null;
  try {
    // Never persist bearer tokens in localStorage anymore (cookie session).
    window.localStorage.removeItem(TOKEN_KEY);
    if (user !== undefined) {
      if (user) window.localStorage.setItem(USER_KEY, JSON.stringify(user));
      else window.localStorage.removeItem(USER_KEY);
    }
  } catch {
    /* storage unavailable */
  }
}

export function getStoredUser(): any | null {
  if (typeof window === "undefined") return null;
  try {
    const raw = window.localStorage.getItem(USER_KEY);
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

function errorMessageFromBody(body: unknown, fallback: string): string {
  if (typeof body === "string" && body.trim()) return body.trim().slice(0, 400);
  if (body && typeof body === "object") {
    const b = body as Record<string, any>;
    if (typeof b.detail === "string") return b.detail;
    if (Array.isArray(b.detail) && b.detail.length)
      return b.detail
        .map((d: any) => (typeof d === "string" ? d : d?.msg || JSON.stringify(d)))
        .join("; ");
    if (typeof b.message === "string") return b.message;
    if (typeof b.error === "string") return b.error;
    if (b.detail && typeof b.detail === "object")
      return b.detail.message || JSON.stringify(b.detail);
  }
  return fallback;
}

async function requestInner<T = any>(
  path: string,
  options: {
    method?: string;
    body?: unknown;
    auth?: boolean;
    raw?: boolean;
  } = {}
): Promise<T> {
  const { method = "GET", body, auth = true, raw = false } = options;
  const headers: Record<string, string> = { Accept: "application/json" };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (auth) {
    const tok = getToken();
    if (tok) headers["Authorization"] = `Bearer ${tok}`;
  }

  let res: Response;
  try {
    res = await fetch(`${apiBase()}${path}`, {
      method,
      headers,
      credentials: "include",
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
  } catch (e) {
    throw new ApiError(
      `Cannot reach the API at ${apiBase()} — is the backend running? (${e instanceof Error ? e.message : "network error"})`,
      0
    );
  }

  if (raw) {
    if (!res.ok) {
      const text = await res.text().catch(() => "");
      let parsed: unknown = text;
      try {
        parsed = text ? JSON.parse(text) : text;
      } catch {
        /* keep text */
      }
      if (res.status === 401) handleUnauthorized();
      throw new ApiError(errorMessageFromBody(parsed, `Request failed (${res.status})`), res.status);
    }
    return res as unknown as T;
  }

  const text = await res.text().catch(() => "");
  let parsed: any = null;
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = text;
    }
  }

  if (!res.ok) {
    if (res.status === 401 && auth) handleUnauthorized();
    throw new ApiError(
      errorMessageFromBody(parsed, `Request failed (${res.status} ${res.statusText})`),
      res.status
    );
  }
  return parsed as T;
}

/* ---------- in-flight request tracking (drives map request pulses) ---------- */

let _inFlight = 0;
const _inFlightListeners = new Set<() => void>();

export function subscribeInFlight(cb: () => void): () => void {
  _inFlightListeners.add(cb);
  return () => {
    _inFlightListeners.delete(cb);
  };
}

export function getInFlightCount(): number {
  return _inFlight;
}

function _notifyInFlight() {
  _inFlightListeners.forEach((cb) => cb());
}

async function request<T = any>(
  path: string,
  options: {
    method?: string;
    body?: unknown;
    auth?: boolean;
    raw?: boolean;
  } = {}
): Promise<T> {
  _inFlight += 1;
  _notifyInFlight();
  try {
    return await requestInner<T>(path, options);
  } finally {
    _inFlight = Math.max(0, _inFlight - 1);
    _notifyInFlight();
  }
}

function handleUnauthorized() {
  setToken(null, null);
  if (typeof window !== "undefined") {
    window.dispatchEvent(new CustomEvent("trace:unauthorized"));
  }
}

/* ---------- normalisation helpers (backend list shapes vary) ---------- */

export function asList(data: any, ...keys: string[]): any[] {
  if (Array.isArray(data)) return data;
  if (!data || typeof data !== "object") return [];
  const candidates = [
    ...keys,
    "items",
    "results",
    "data",
    "entities",
    "evidence",
    "investigations",
    "workspaces",
    "sources",
    "alerts",
    "audit",
    "events",
    "records",
    "nodes",
  ];
  for (const k of candidates) {
    if (Array.isArray(data[k])) return data[k];
  }
  return [];
}

export function totalOf(data: any, list: any[]): number | null {
  if (data && typeof data === "object" && !Array.isArray(data)) {
    for (const k of ["total", "count", "total_count"]) {
      if (typeof data[k] === "number") return data[k];
    }
  }
  return null;
}

export function pick(obj: any, keys: string[]): any {
  if (!obj || typeof obj !== "object") return undefined;
  for (const k of keys) {
    if (obj[k] !== undefined && obj[k] !== null && obj[k] !== "") return obj[k];
  }
  return undefined;
}

function qs(params: Record<string, string | number | undefined | null>): string {
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== "") sp.set(k, String(v));
  }
  const s = sp.toString();
  return s ? `?${s}` : "";
}

/* ---------- types (loose where the contract is loose) ---------- */

export interface AuthUser {
  id?: string;
  email?: string;
  display_name?: string;
  [k: string]: any;
}

export interface GraphNode {
  id: string;
  label: string;
  type: string;
  confidence: number | null;
  verification?: string | null;
  meta?: Record<string, any>;
  [k: string]: any;
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  type: string;
  confidence: number | null;
  evidence_ids: string[];
  meta?: Record<string, any>;
  [k: string]: any;
}

export interface GraphData {
  nodes: GraphNode[];
  edges: GraphEdge[];
  truncated: boolean;
}

export type EvidenceItem = Record<string, any>;
export type CollectResult = {
  run_id?: string;
  sources?: Array<{ source_id: string; status: string; error?: string | null; records?: number }>;
  evidence_ids?: string[];
  entities?: any[];
  relationships?: any[];
  [k: string]: any;
};

/* ---------- endpoints ---------- */

export async function login(email: string, password: string) {
  return request<{ access_token: string; user: AuthUser }>("/api/v1/auth/login", {
    method: "POST",
    body: { email, password },
    auth: false,
  });
}

export async function register(email: string, password: string, displayName?: string) {
  const body: Record<string, string> = { email, password };
  if (displayName) body.display_name = displayName;
  return request<{ access_token: string; user: AuthUser }>("/api/v1/auth/register", {
    method: "POST",
    body,
    auth: false,
  });
}

export async function getMe(): Promise<AuthUser> {
  return request<AuthUser>("/api/v1/auth/me");
}

export async function logout(): Promise<{ ok: boolean }> {
  return request<{ ok: boolean }>("/api/v1/auth/logout", { method: "POST" });
}

export async function checkHealth(): Promise<{ ok: boolean; detail?: string }> {
  try {
    const res = await fetch(`${apiBase()}/health`, { headers: { Accept: "application/json" } });
    if (!res.ok) return { ok: false, detail: `Health check returned ${res.status}` };
    return { ok: true };
  } catch (e) {
    return { ok: false, detail: e instanceof Error ? e.message : "unreachable" };
  }
}

export async function listWorkspaces(): Promise<any[]> {
  const data = await request(`/api/v1/workspaces`);
  return asList(data, "workspaces");
}

export async function createWorkspace(name: string) {
  return request(`/api/v1/workspaces`, { method: "POST", body: { name } });
}

export async function listInvestigations(workspaceId?: string | null): Promise<any[]> {
  const data = await request(`/api/v1/investigations${qs({ workspace_id: workspaceId })}`);
  return asList(data, "investigations");
}

export async function createInvestigation(payload: {
  workspace_id: string;
  title: string;
  scope?: string;
  targets?: string[];
}) {
  return request(`/api/v1/investigations`, { method: "POST", body: payload });
}

export async function patchInvestigation(id: string, payload: Record<string, any>) {
  return request(`/api/v1/investigations/${encodeURIComponent(id)}`, {
    method: "PATCH",
    body: payload,
  });
}

export async function collect(payload: {
  workspace_id: string;
  investigation_id?: string | null;
  target: string;
  sources?: string[];
}): Promise<CollectResult> {
  const body: Record<string, any> = {
    workspace_id: payload.workspace_id,
    target: payload.target,
  };
  if (payload.investigation_id) body.investigation_id = payload.investigation_id;
  if (payload.sources && payload.sources.length) body.sources = payload.sources;
  return request<CollectResult>(`/api/v1/collect`, { method: "POST", body });
}

export interface MergeEntitiesResult {
  merged_into: string;
  relationships_moved: number;
  relationships_deduped: number;
  meta_keys_merged: number;
  [k: string]: any;
}

export async function mergeEntities(payload: {
  workspace_id: string;
  source_id: string;
  target_id: string;
}): Promise<MergeEntitiesResult> {
  return request<MergeEntitiesResult>(`/api/v1/entities/merge`, { method: "POST", body: payload });
}

export async function searchEntities(params: {
  q: string;
  workspace_id?: string | null;
  entity_type?: string | null;
  limit?: number;
}): Promise<any[]> {
  const data = await request(
    `/api/v1/search${qs({
      q: params.q,
      workspace_id: params.workspace_id,
      entity_type: params.entity_type,
      limit: params.limit ?? 50,
    })}`
  );
  return asList(data, "results", "entities", "items");
}

export async function listEntities(params: {
  workspace_id?: string | null;
  type?: string | null;
  q?: string | null;
  limit?: number;
}): Promise<{ list: any[]; total: number | null }> {
  const data = await request(
    `/api/v1/entities${qs({
      workspace_id: params.workspace_id,
      type: params.type,
      q: params.q,
      limit: params.limit ?? 200,
    })}`
  );
  const list = asList(data, "entities", "items", "results");
  return { list, total: totalOf(data, list) };
}

export async function getEntity(id: string): Promise<any> {
  return request(`/api/v1/entities/${encodeURIComponent(id)}`);
}

export async function getGraph(params: {
  aggregate_leaves?: boolean;
  workspace_id?: string | null;
  investigation_id?: string | null;
  limit?: number;
}): Promise<GraphData> {
  const data = await request(
    `/api/v1/graph${qs({
      workspace_id: params.workspace_id,
      investigation_id: params.investigation_id,
      limit: params.limit ?? 500,
      aggregate_leaves:
        params.aggregate_leaves === undefined ? undefined : String(params.aggregate_leaves),
    })}`
  );
  const nodesRaw = asList(data, "nodes");
  const edgesRaw = asList(data, "edges", "relationships");
  const nodes: GraphNode[] = nodesRaw.map((n: any) => ({
    ...n,
    id: String(n.id ?? n.entity_id ?? n._id ?? ""),
    label: String(n.label ?? n.name ?? n.value ?? n.id ?? "Unknown"),
    type: String(n.type ?? n.entity_type ?? n.kind ?? "entity"),
    confidence: typeof n.confidence === "number" ? n.confidence : null,
    verification: n.verification ?? null,
    meta: n.meta && typeof n.meta === "object" ? n.meta : {},
  }));
  const edges: GraphEdge[] = edgesRaw.map((e: any, i: number) => ({
    ...e,
    id: String(e.id ?? `${e.source ?? e.from}->${e.target ?? e.to}#${i}`),
    source: String(e.source ?? e.from ?? e.source_id ?? ""),
    target: String(e.target ?? e.to ?? e.target_id ?? ""),
    type: String(e.type ?? e.relationship ?? e.label ?? "related_to"),
    confidence: typeof e.confidence === "number" ? e.confidence : null,
    evidence_ids: Array.isArray(e.evidence_ids) ? e.evidence_ids.map(String) : [],
    meta: e.meta && typeof e.meta === "object" ? e.meta : {},
  }));
  return {
    nodes: nodes.filter((n) => n.id),
    edges: edges.filter((e) => e.source && e.target),
    truncated: Boolean(data?.truncated),
  };
}

export async function listEvidence(params: {
  workspace_id?: string | null;
  investigation_id?: string | null;
  limit?: number;
}): Promise<EvidenceItem[]> {
  const data = await request(
    `/api/v1/evidence${qs({
      workspace_id: params.workspace_id,
      investigation_id: params.investigation_id,
      limit: params.limit ?? 500,
    })}`
  );
  return asList(data, "evidence", "items", "results");
}

export async function copilotAsk(payload: {
  workspace_id: string;
  investigation_id?: string | null;
  question: string;
}) {
  const body: Record<string, any> = {
    workspace_id: payload.workspace_id,
    question: payload.question,
  };
  if (payload.investigation_id) body.investigation_id = payload.investigation_id;
  return request(`/api/v1/copilot/ask`, { method: "POST", body });
}

export async function createWatch(payload: {
  workspace_id: string;
  target: string;
  [k: string]: any;
}) {
  return request(`/api/v1/monitoring/watches`, { method: "POST", body: payload });
}

export async function runMonitoring(payload: { workspace_id: string }) {
  return request(`/api/v1/monitoring/run`, { method: "POST", body: payload });
}

export async function listWatches(workspaceId?: string | null): Promise<any[]> {
  const data = await request(
    `/api/v1/monitoring/watches${qs({ workspace_id: workspaceId })}`
  );
  return asList(data, "watches", "items", "results");
}

export async function listAlerts(workspaceId?: string | null): Promise<any[]> {
  const data = await request(
    `/api/v1/monitoring/alerts${qs({ workspace_id: workspaceId })}`
  );
  return asList(data, "alerts", "items", "results");
}

export interface EgressInfo {
  clearnet: { mode: string; exit_ip: string | null; direct_exit_ip?: string | null; error?: string | null };
  tor: { reachable: boolean; exit_ip: string | null; is_tor: boolean; error?: string | null };
  proxy_configured: boolean;
  checked_at?: string;
}

export async function getEgress(refresh = false): Promise<EgressInfo> {
  return request(`/api/v1/egress${refresh ? "?refresh=true" : ""}`);
}

export async function listSources(): Promise<any[]> {
  const data = await request(`/api/v1/sources`);
  return asList(data, "sources", "items", "results");
}

export async function listAudit(workspaceId?: string | null): Promise<any[]> {
  const data = await request(`/api/v1/audit${qs({ workspace_id: workspaceId })}`);
  return asList(data, "audit", "items", "events", "results");
}

export async function exportReportBlob(id: string, format: "json" | "csv" | "html" | "pdf"): Promise<Blob> {
  const res = (await request(`/api/v1/reports/${encodeURIComponent(id)}/export${qs({ format })}`, {
    raw: true,
  })) as unknown as Response;
  return res.blob();
}

/* ---------- control plane (dashboard administration) ---------- */

export async function getAdminSettings(): Promise<any> {
  return request(`/api/v1/admin/settings`);
}

export async function updateAdminSettings(values: Record<string, string>): Promise<any> {
  return request(`/api/v1/admin/settings`, { method: "PUT", body: { values } });
}

export async function getWorkerStatus(): Promise<any> {
  return request(`/api/v1/admin/worker/status`);
}

export async function startWorker(intervalMinutes: number): Promise<any> {
  return request(`/api/v1/admin/worker/start`, { method: "POST", body: { interval_minutes: intervalMinutes } });
}

export async function stopWorker(): Promise<any> {
  return request(`/api/v1/admin/worker/stop`, { method: "POST" });
}

export async function runWorkerNow(): Promise<any> {
  return request(`/api/v1/admin/worker/run-now`, { method: "POST" });
}

export async function getTorStatus(): Promise<any> {
  return request(`/api/v1/admin/tor/status`);
}

export async function startTor(): Promise<any> {
  return request(`/api/v1/admin/tor/start`, { method: "POST" });
}

export async function stopTor(): Promise<any> {
  return request(`/api/v1/admin/tor/stop`, { method: "POST" });
}

export async function getMigrateStatus(): Promise<any> {
  return request(`/api/v1/admin/migrate/status`);
}

export async function runMigrations(): Promise<any> {
  return request(`/api/v1/admin/migrate/run`, { method: "POST" });
}

export async function runEval(workspaceId: string): Promise<any> {
  return request(`/api/v1/admin/eval/run`, { method: "POST", body: { workspace_id: workspaceId } });
}

export async function listEvalRuns(workspaceId?: string | null): Promise<any[]> {
  const data = await request(`/api/v1/admin/eval/runs${qs({ workspace_id: workspaceId })}`);
  return asList(data, "runs", "items", "results");
}

export async function runBenchmark(workspaceId: string): Promise<any> {
  return request(`/api/v1/admin/benchmark/run`, { method: "POST", body: { workspace_id: workspaceId } });
}

export async function listBenchmarkRuns(workspaceId?: string | null): Promise<any[]> {
  const data = await request(`/api/v1/admin/benchmark/runs${qs({ workspace_id: workspaceId })}`);
  return asList(data, "runs", "items", "results");
}

export async function getPreflight(backendPort = 8000, webPort = 3000): Promise<any> {
  return request(`/api/v1/admin/preflight${qs({ backend_port: backendPort, web_port: webPort })}`);
}

export async function getDeploymentConfigs(backendPort = 8000, webPort = 3000, host = "127.0.0.1"): Promise<any> {
  return request(`/api/v1/admin/deployment/configs${qs({ backend_port: backendPort, web_port: webPort, host })}`);
}

/* ---------- MFA / SSO ---------- */

export async function mfaEnroll(): Promise<any> {
  return request(`/api/v1/auth/mfa/enroll`, { method: "POST" });
}

export async function mfaVerify(code: string): Promise<any> {
  return request(`/api/v1/auth/mfa/verify`, { method: "POST", body: { code } });
}

export async function mfaDisable(password: string, code: string): Promise<any> {
  return request(`/api/v1/auth/mfa/disable`, { method: "POST", body: { password, code } });
}

export async function mfaLogin(mfaToken: string, code: string): Promise<any> {
  return request(`/api/v1/auth/mfa/login`, { method: "POST", body: { mfa_token: mfaToken, code } });
}

export async function getOidcStatus(): Promise<{ configured: boolean }> {
  return request(`/api/v1/auth/oidc/status`, { auth: false });
}

export function oidcLoginUrl(): string {
  return `${apiBase()}/api/v1/auth/oidc/login`;
}

/* ---------- persisted reports ---------- */

export async function listPersistedReports(workspaceId?: string | null): Promise<any[]> {
  const data = await request(`/api/v1/reports${qs({ workspace_id: workspaceId })}`);
  return asList(data, "reports", "items", "results");
}

export async function createPersistedReport(payload: {
  workspace_id: string;
  investigation_id?: string | null;
  title: string;
  body?: string;
  status?: string;
}): Promise<any> {
  return request(`/api/v1/reports`, { method: "POST", body: payload });
}

export async function getPersistedReport(id: string): Promise<any> {
  return request(`/api/v1/reports/${encodeURIComponent(id)}`);
}

export async function patchPersistedReport(
  id: string,
  payload: { title?: string; body?: string; status?: string }
): Promise<any> {
  return request(`/api/v1/reports/${encodeURIComponent(id)}`, { method: "PATCH", body: payload });
}

export async function listReportVersions(id: string): Promise<any[]> {
  const data = await request(`/api/v1/reports/${encodeURIComponent(id)}/versions`);
  return asList(data, "versions", "items", "results");
}

export async function uploadEvidence(workspaceId: string, file: File): Promise<any> {
  const fd = new FormData();
  fd.append("workspace_id", workspaceId);
  fd.append("file", file);
  const headers: Record<string, string> = {};
  const tok = getToken();
  if (tok) headers["Authorization"] = `Bearer ${tok}`;
  const res = await fetch(`${apiBase()}/api/v1/evidence/upload`, {
    method: "POST",
    headers,
    credentials: "include",
    body: fd,
  });
  const text = await res.text().catch(() => "");
  let parsed: any = null;
  try {
    parsed = text ? JSON.parse(text) : null;
  } catch {
    parsed = text;
  }
  if (!res.ok) {
    if (res.status === 401) handleUnauthorized();
    throw new ApiError(errorMessageFromBody(parsed, `Upload failed (${res.status})`), res.status);
  }
  return parsed;
}

export async function deleteEvidence(id: string): Promise<any> {
  return request(`/api/v1/evidence/${encodeURIComponent(id)}`, { method: "DELETE" });
}

export async function runRetention(workspaceId: string, days: number): Promise<any> {
  return request(`/api/v1/admin/retention/run`, {
    method: "POST",
    body: { workspace_id: workspaceId, days },
  });
}

export async function exportWorkspaceBlob(workspaceId: string): Promise<Blob> {
  const res = (await request(`/api/v1/admin/workspace-export${qs({ workspace_id: workspaceId })}`, {
    raw: true,
  })) as unknown as Response;
  return res.blob();
}

export async function listAgentRuns(workspaceId?: string | null): Promise<any[]> {
  const data = await request(`/api/v1/admin/agents/runs${qs({ workspace_id: workspaceId })}`);
  return asList(data, "runs", "items", "results");
}

/* ---------- jobs / sessions / recovery / backup / drill / usage ---------- */

export async function collectAsync(payload: {
  workspace_id: string;
  target: string;
  investigation_id?: string | null;
  sources?: string[];
}): Promise<any> {
  const body: Record<string, any> = {
    workspace_id: payload.workspace_id,
    target: payload.target,
  };
  if (payload.investigation_id) body.investigation_id = payload.investigation_id;
  if (payload.sources && payload.sources.length) body.sources = payload.sources;
  return request(`/api/v1/collect/async`, { method: "POST", body });
}

export async function listJobs(workspaceId?: string | null, status?: string | null): Promise<any[]> {
  const data = await request(`/api/v1/jobs${qs({ workspace_id: workspaceId, status })}`);
  return asList(data, "jobs", "items", "results");
}

export async function getJob(id: string): Promise<any> {
  return request(`/api/v1/jobs/${encodeURIComponent(id)}`);
}

export async function cancelJob(id: string): Promise<any> {
  return request(`/api/v1/jobs/${encodeURIComponent(id)}/cancel`, { method: "POST" });
}

export async function getSessions(): Promise<any[]> {
  const data = await request(`/api/v1/auth/sessions`);
  return asList(data, "sessions", "items", "results");
}

export async function revokeSession(id: string): Promise<any> {
  return request(`/api/v1/auth/sessions/${encodeURIComponent(id)}`, { method: "DELETE" });
}

export async function requestPasswordReset(email: string): Promise<any> {
  return request(`/api/v1/auth/password-reset/request`, {
    method: "POST",
    body: { email },
    auth: false,
  });
}

export async function confirmPasswordReset(token: string, password: string): Promise<any> {
  return request(`/api/v1/auth/password-reset/confirm`, {
    method: "POST",
    body: { token, password },
    auth: false,
  });
}

export async function adminPasswordResetLink(email: string): Promise<any> {
  return request(`/api/v1/admin/password-reset/link`, { method: "POST", body: { email } });
}

export async function exchangeCookieToken(token: string): Promise<any> {
  return request(`/api/v1/auth/cookie-exchange`, { method: "POST", body: { token } });
}

export async function mfaRegenerateRecovery(password: string): Promise<any> {
  return request(`/api/v1/auth/mfa/recovery/regenerate`, { method: "POST", body: { password } });
}

export async function requestEmailVerification(): Promise<any> {
  return request(`/api/v1/auth/email-verification/request`, { method: "POST" });
}

export async function confirmEmailVerification(token: string): Promise<any> {
  return request(`/api/v1/auth/email-verification/confirm`, {
    method: "POST",
    body: { token },
    auth: false,
  });
}

export async function runBackup(): Promise<any> {
  return request(`/api/v1/admin/backup/run`, { method: "POST" });
}

export async function runDrill(backendPort = 8443): Promise<any> {
  return request(`/api/v1/admin/deployment/drill`, {
    method: "POST",
    body: { backend_port: backendPort },
  });
}

export async function getUsageSummary(workspaceId?: string | null): Promise<any> {
  return request(`/api/v1/admin/usage/summary${qs({ workspace_id: workspaceId })}`);
}

export async function deleteWorkspace(id: string): Promise<any> {
  return request(`/api/v1/workspaces/${encodeURIComponent(id)}`, { method: "DELETE" });
}

export async function exportPersistedReportBlob(id: string, format: "json" | "pdf"): Promise<Blob> {
  const res = (await request(`/api/v1/reports/${encodeURIComponent(id)}/export${qs({ format })}`, {
    raw: true,
  })) as unknown as Response;
  return res.blob();
}
