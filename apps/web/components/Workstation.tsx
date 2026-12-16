"use client";

import { useCallback, useEffect, useMemo, useRef, useState, useSyncExternalStore } from "react";
import {
  Activity,
  Archive,
  Bot,
  Briefcase,
  Database,
  Fingerprint,
  History,
  LayoutGrid,
  LogOut,
  Network,
  PanelLeftClose,
  PanelLeftOpen,
  Search,
  ShieldAlert,
  SlidersHorizontal,
  FileText,
  X,
  type LucideIcon,
} from "lucide-react";
import {
  apiBase,
  checkHealth,
  createWorkspace,
  getEntity,
  getGraph,
  getInFlightCount,
  getMe,
  getOidcStatus,
  getStoredUser,
  getToken,
  confirmEmailVerification,
  confirmPasswordReset,
  mfaLogin as apiMfaLogin,
  oidcLoginUrl,
  requestPasswordReset,
  subscribeInFlight,
  listEvidence,
  listInvestigations,
  listWorkspaces,
  login as apiLogin,
  logout as apiLogout,
  pick,
  register as apiRegister,
  setToken as storeToken,
  type EvidenceItem,
  type GraphData,
} from "@/lib/api";
import { evEntityIds, evId } from "@/lib/utils";
import GraphView from "./GraphView";
import { EdgePanel, EntityPanel, type PanelCallbacks } from "./EntityPanel";
import {
  AuditView,
  ControlView,
  CopilotView,
  EntitiesView,
  EvidenceView,
  InvestigationsView,
  MonitoringView,
  OverviewView,
  ReportsView,
  SearchView,
  SourcesView,
  ThreatIntelView,
} from "./Views";
import { btnPrimary, ErrorBanner, Field, inputCls, StatusDot } from "./ui";
import type { OpenNode } from "./Views";

type ViewId =
  | "overview"
  | "search"
  | "investigations"
  | "graph"
  | "entities"
  | "threat"
  | "monitoring"
  | "evidence"
  | "copilot"
  | "control"
  | "reports"
  | "sources"
  | "audit";

interface NavItem {
  id: ViewId;
  label: string;
  icon: LucideIcon;
}

const NAV_GROUPS: Array<{ title: string; items: NavItem[] }> = [
  {
    title: "Workspace",
    items: [
      { id: "overview", label: "Overview", icon: LayoutGrid },
      { id: "search", label: "Search", icon: Search },
      { id: "investigations", label: "Investigations", icon: Briefcase },
    ],
  },
  {
    title: "Intelligence",
    items: [
      { id: "graph", label: "Graph", icon: Network },
      { id: "entities", label: "Entities", icon: Fingerprint },
      { id: "threat", label: "Threat Intel", icon: ShieldAlert },
    ],
  },
  {
    title: "Operations",
    items: [
      { id: "monitoring", label: "Monitoring", icon: Activity },
      { id: "evidence", label: "Evidence", icon: Archive },
      { id: "copilot", label: "AI Analyst", icon: Bot },
      { id: "control", label: "Control Center", icon: SlidersHorizontal },
    ],
  },
  {
    title: "Output",
    items: [
      { id: "reports", label: "Reports", icon: FileText },
      { id: "sources", label: "Sources", icon: Database },
      { id: "audit", label: "Audit", icon: History },
    ],
  },
];

const ALL_NAV = NAV_GROUPS.flatMap((g) => g.items);
const SIMPLE_VIEWS = new Set<ViewId>(["overview", "search", "investigations", "graph", "copilot", "reports"]);
const viewLabel = (v: ViewId) => ALL_NAV.find((n) => n.id === v)?.label ?? v;

/* ============================== Auth gate ============================== */

function AuthGate({ onAuthed }: { onAuthed: (token: string, user: any) => void }) {
  const [mode, setMode] = useState<"login" | "register">("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [mfaToken, setMfaToken] = useState("");
  const [mfaCode, setMfaCode] = useState("");
  const [ssoConfigured, setSsoConfigured] = useState(false);
  const [resetToken, setResetToken] = useState("");
  const [resetPw, setResetPw] = useState("");
  const [verifyToken, setVerifyToken] = useState("");
  const [showForgot, setShowForgot] = useState(false);
  const [authMsg, setAuthMsg] = useState("");

  useEffect(() => {
    getOidcStatus()
      .then((s) => setSsoConfigured(Boolean(s.configured)))
      .catch(() => setSsoConfigured(false));
    try {
      const params = new URLSearchParams(window.location.search);
      const rt = params.get("reset_token");
      const vt = params.get("verify_token");
      if (rt) setResetToken(rt);
      if (vt) setVerifyToken(vt);
    } catch {
      /* ignore */
    }
  }, []);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      const r: any =
        mode === "login"
          ? await apiLogin(email.trim(), password)
          : await apiRegister(email.trim(), password, displayName.trim() || undefined);
      if (r?.mfa_required && r?.mfa_token) {
        setMfaToken(String(r.mfa_token));
        return;
      }
      if (!r?.access_token) throw new Error("The API did not return an access token.");
      onAuthed(r.access_token, r.user ?? { email: email.trim() });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authentication failed");
    } finally {
      setBusy(false);
    }
  }

  async function submitMfa(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      const r = await apiMfaLogin(mfaToken, mfaCode.trim());
      if (!r?.access_token) throw new Error("The API did not return an access token.");
      onAuthed(r.access_token, r.user ?? { email: email.trim() });
    } catch (err) {
      setError(err instanceof Error ? err.message : "MFA verification failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="grid min-h-screen bg-[#0A0A0A] lg:grid-cols-2">
      <section className="relative hidden flex-col justify-between overflow-hidden border-r border-[#262626] bg-[#0C0C0C] p-8 lg:flex" aria-label="About TRACE">
        <div
          aria-hidden
          className="pointer-events-none absolute inset-0 opacity-70"
          style={{
            backgroundImage: "radial-gradient(circle, #1C1C1C 1px, transparent 1px)",
            backgroundSize: "26px 26px",
          }}
        />
        <div className="relative">
          <p className="text-xl font-bold tracking-[0.22em] text-white">
            TRACE<span className="text-[#1E9BF0]">.</span>
          </p>
          <p className="micro-label mt-2">Investigation workstation</p>
        </div>
        <div className="relative space-y-5">
          <p className="max-w-md text-2xl font-light leading-snug text-[#EDEDE8]">
            Entities, evidence and relationships — collected, graphed, and kept auditable.
          </p>
          <ul className="space-y-2 text-sm text-[#9A978E]">
            <li className="flex gap-2"><span className="text-[#C9B458]">—</span> Live entity graph with path-finding and time scrubbing</li>
            <li className="flex gap-2"><span className="text-[#C9B458]">—</span> Evidence vault with content hashes and source attribution</li>
            <li className="flex gap-2"><span className="text-[#C9B458]">—</span> Analyst answers that cite the evidence they used</li>
          </ul>
        </div>
        <div className="relative border-t border-[#222222] pt-4">
          <p className="micro-label">API endpoint</p>
          <p className="tnum mt-1 break-all text-xs text-[#9A978E]">{apiBase()}</p>
          <p className="mt-1 text-[11px] text-[#6E6B63]">Set NEXT_PUBLIC_API_URL to point this workstation at another backend.</p>
        </div>
      </section>

      <section className="flex items-center justify-center px-4 py-10" aria-label="Sign in">
        <div className="w-full max-w-sm">
          <p className="text-lg font-bold tracking-[0.22em] text-white lg:hidden">
            TRACE<span className="text-[#1E9BF0]">.</span>
          </p>
          <h1 className="mt-2 text-xl font-semibold text-white">{mode === "login" ? "Sign in" : "Create account"}</h1>
          <p className="mt-1 text-xs text-[#9A978E]">
            Access is issued by the TRACE API. Your token stays in this browser only.
          </p>

          <div className="mt-5 flex border border-[#2A2A2A]" role="tablist" aria-label="Authentication mode">
            {(["login", "register"] as const).map((m) => (
              <button
                key={m}
                type="button"
                role="tab"
                aria-selected={mode === m}
                onClick={() => {
                  setMode(m);
                  setError("");
                }}
                className={`h-9 flex-1 text-sm ${mode === m ? "bg-[#1E9BF0] font-medium text-white" : "bg-[#121212] text-[#9A978E] hover:text-white"}`}
              >
                {m === "login" ? "Sign in" : "Register"}
              </button>
            ))}
          </div>

          <form onSubmit={submit} className="mt-5 space-y-4">
            {mode === "register" ? (
              <Field label="Display name" htmlFor="auth-name">
                <input id="auth-name" value={displayName} onChange={(e) => setDisplayName(e.target.value)} placeholder="Analyst name" autoComplete="name" className={inputCls} />
              </Field>
            ) : null}
            <Field label="Email" htmlFor="auth-email">
              <input
                id="auth-email"
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="analyst@example.com"
                autoComplete="email"
                className={inputCls}
              />
            </Field>
            <Field label="Password" htmlFor="auth-password">
              <input
                id="auth-password"
                type="password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="••••••••••"
                autoComplete={mode === "login" ? "current-password" : "new-password"}
                className={inputCls}
              />
            </Field>
            <ErrorBanner message={error} />
            <button type="submit" disabled={busy || !email.trim() || !password} className={`${btnPrimary} w-full`}>
              {busy ? "Contacting API…" : mode === "login" ? "Sign in" : "Create account"}
            </button>
          </form>
          {mfaToken ? (
            <form onSubmit={submitMfa} className="mt-4 space-y-3 border border-[#2A2A2A] bg-[#101010] p-3">
              <p className="text-xs text-[#9A978E]">Two-factor authentication required. Enter the 6-digit code from your authenticator app.</p>
              <Field label="Authenticator code" htmlFor="auth-mfa-code">
                <input
                  id="auth-mfa-code"
                  value={mfaCode}
                  onChange={(e) => setMfaCode(e.target.value)}
                  placeholder="123456"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  className={inputCls}
                />
              </Field>
              <button type="submit" disabled={busy || mfaCode.trim().length < 6} className={`${btnPrimary} w-full`}>
                {busy ? "Verifying…" : "Verify & sign in"}
              </button>
            </form>
          ) : null}
          {resetToken ? (
            <form
              onSubmit={async (e) => {
                e.preventDefault();
                setBusy(true);
                setError("");
                try {
                  await confirmPasswordReset(resetToken, resetPw);
                  setResetToken("");
                  setResetPw("");
                  setAuthMsg("Password updated — sign in with your new password.");
                  window.history.replaceState({}, "", window.location.pathname);
                } catch (err) {
                  setError(err instanceof Error ? err.message : "Reset failed");
                } finally {
                  setBusy(false);
                }
              }}
              className="mt-4 space-y-3 border border-[#2A2A2A] bg-[#101010] p-3"
            >
              <p className="text-xs text-[#9A978E]">Set a new password for your account (minimum 10 characters).</p>
              <Field label="New password" htmlFor="auth-reset-pw">
                <input id="auth-reset-pw" type="password" value={resetPw} onChange={(e) => setResetPw(e.target.value)} className={inputCls} autoComplete="new-password" />
              </Field>
              <button type="submit" disabled={busy || resetPw.length < 10} className={`${btnPrimary} w-full`}>
                {busy ? "Updating…" : "Update password"}
              </button>
            </form>
          ) : verifyToken ? (
            <div className="mt-4 border border-[#2A2A2A] bg-[#101010] p-3">
              <button
                type="button"
                className={`${btnPrimary} w-full`}
                disabled={busy}
                onClick={async () => {
                  setBusy(true);
                  try {
                    await confirmEmailVerification(verifyToken);
                    setVerifyToken("");
                    setAuthMsg("Email verified — thank you.");
                    window.history.replaceState({}, "", window.location.pathname);
                  } catch (err) {
                    setError(err instanceof Error ? err.message : "Verification failed");
                  } finally {
                    setBusy(false);
                  }
                }}
              >
                Verify my email
              </button>
            </div>
          ) : null}
          {authMsg ? <p role="status" className="mt-3 text-xs text-[#96C9AE]">{authMsg}</p> : null}
          {mode === "login" && !resetToken ? (
            showForgot ? (
              <div className="mt-4 border border-[#2A2A2A] bg-[#101010] p-3">
                <p className="text-xs text-[#9A978E]">Enter your account email to receive a reset link.</p>
                <button
                  type="button"
                  className={`${btnPrimary} mt-2 w-full`}
                  disabled={busy || !email.trim()}
                  onClick={async () => {
                    setBusy(true);
                    setError("");
                    try {
                      const r: any = await requestPasswordReset(email.trim());
                      setAuthMsg(String(r?.message ?? "If that account exists, a reset link is on its way."));
                      if (r?.dev_reset_url) setAuthMsg(`Local mode reset link: ${r.dev_reset_url}`);
                    } catch (err) {
                      setError(err instanceof Error ? err.message : "Request failed");
                    } finally {
                      setBusy(false);
                    }
                  }}
                >
                  Send reset link
                </button>
              </div>
            ) : (
              <button type="button" className="mt-3 text-xs text-[#7FC4F5] underline" onClick={() => setShowForgot(true)}>
                Forgot password?
              </button>
            )
          ) : null}
          {ssoConfigured ? (
            <a href={oidcLoginUrl()} className={`${btnPrimary} mt-4 block w-full text-center`}>
              Sign in with SSO
            </a>
          ) : null}
          <p className="mt-4 text-center text-[11px] text-[#6E6B63]">
            No account yet? Switch to Register above — accounts are created directly in the API.
          </p>
        </div>
      </section>
    </div>
  );
}

/* ============================== Workstation shell ============================== */

export default function Workstation() {
  const [booting, setBooting] = useState(true);
  const [token, setToken] = useState<string | null>(null);
  const [user, setUser] = useState<any | null>(null);

  const inFlightCount = useSyncExternalStore(subscribeInFlight, getInFlightCount, () => 0);
const [view, setView] = useState<ViewId>("overview");
  const [simpleMode, setSimpleMode] = useState<boolean>(() => {
    try {
      return window.localStorage.getItem("trace_simple") !== "0";
    } catch {
      return true;
    }
  });
  const isPlatformAdmin = user?.role === "owner" || user?.role === "admin";
  const navVisible = useCallback(
    (id: ViewId) => {
      // Control Center is a platform-admin console; never show analysts a
      // dead-end of 403 panels. The API gate remains the real enforcement.
      if (id === "control" && !isPlatformAdmin) return false;
      return !simpleMode || SIMPLE_VIEWS.has(id);
    },
    [simpleMode, isPlatformAdmin]
  );
  const [navOpen, setNavOpen] = useState(true);
  const [health, setHealth] = useState<{ ok: boolean; detail?: string } | null>(null);
  const [toast, setToast] = useState("");
  useEffect(() => {
    if (!toast) return;
    const t = setTimeout(() => setToast(""), 7000);
    return () => clearTimeout(t);
  }, [toast]);

  const [workspaces, setWorkspaces] = useState<any[]>([]);
  const [workspaceId, setWorkspaceId] = useState<string | null>(null);
  const [investigations, setInvestigations] = useState<any[]>([]);
  const [invLoading, setInvLoading] = useState(false);
  const [invError, setInvError] = useState("");
  const [investigationId, setInvestigationId] = useState<string | null>(null);

  const [graph, setGraph] = useState<GraphData>({ nodes: [], edges: [], truncated: false });
  const [graphLoading, setGraphLoading] = useState(false);
  const [graphError, setGraphError] = useState("");
  const [evidence, setEvidence] = useState<EvidenceItem[]>([]);

  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [selectedEdgeId, setSelectedEdgeId] = useState<string | null>(null);
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [focusRequest, setFocusRequest] = useState<{ id: string; nonce: number } | null>(null);
  const [entityDetail, setEntityDetail] = useState<any | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState("");
  const [cutoff, setCutoff] = useState<Date | null>(null);
  const [focusEvidenceId, setFocusEvidenceId] = useState<string | null>(null);

  const defaultViewDecided = useRef(false);
  const userNavigated = useRef(false);

  const goView = useCallback((v: ViewId) => {
    userNavigated.current = true;
    setView(v);
  }, []);

  const toggleSimple = useCallback(() => {
    setSimpleMode((v) => {
      const next = !v;
      try {
        window.localStorage.setItem("trace_simple", next ? "1" : "0");
      } catch {
        /* ignore */
      }
      if (next && !SIMPLE_VIEWS.has(view)) goView("overview");
      return next;
    });
  }, [view, goView]);

  // A non-admin must never land on the (hidden) Control Center view.
  useEffect(() => {
    if (view === "control" && user && !isPlatformAdmin) goView("overview");
  }, [view, user, isPlatformAdmin, goView]);

  /* ----- boot: restore session (incl. SSO ?token= redirect landing) ----- */
  useEffect(() => {
    let t = getToken();
    try {
      const params = new URLSearchParams(window.location.search);
      const ssoToken = params.get("token");
      if (ssoToken) {
        storeToken(ssoToken);
        t = ssoToken;
        window.history.replaceState({}, "", window.location.pathname);
      }
    } catch {
      /* ignore */
    }
    if (t) {
      setToken(t);
      setUser(getStoredUser());
      // Confirm the restored bearer token with the API and refresh the user
      // record. A 401 clears the session via the trace:unauthorized handler;
      // network errors keep the cached user so offline-ish dev still renders.
      getMe()
        .then((u) => {
          setUser(u);
          storeToken(t, u);
        })
        .catch(() => {
          /* handled by 401 plumbing or left as cached user */
        });
      /* Workspace/investigation selection is restored only AFTER validation
         against the live lists (see loadWorkspaces / loadInvestigations) —
         restoring a stale id from a previous database caused spurious
         "Workspace not found" errors on boot. */
      setBooting(false);
    } else {
      // No in-memory/legacy token: probe the HttpOnly cookie session.
      // Bounded wait: never leave the workstation stuck on the loading
      // screen if the backend is slow to answer.
      let settled = false;
      const done = () => {
        if (!settled) {
          settled = true;
          setBooting(false);
        }
      };
      const timer = window.setTimeout(done, 8000);
      getMe()
        .then((u) => {
          if (settled) return;
          setToken("cookie");
          setUser(u);
          storeToken(null, u);
        })
        .catch(() => {
          /* genuinely signed out */
        })
        .finally(() => {
          window.clearTimeout(timer);
          done();
        });
    }
  }, []);

  /* ----- session expiry plumbing ----- */
  useEffect(() => {
    const onUnauth = () => {
      setToken(null);
      setUser(null);
      setGraph({ nodes: [], edges: [], truncated: false });
      setEvidence([]);
      setInvestigations([]);
      setWorkspaces([]);
      setSelectedNodeId(null);
      setSelectedEdgeId(null);
      setView("overview");
      defaultViewDecided.current = false;
    };
    window.addEventListener("trace:unauthorized", onUnauth);
    return () => window.removeEventListener("trace:unauthorized", onUnauth);
  }, []);

  const handleAuthed = useCallback((tok: string, u: any) => {
    storeToken(tok, u);
    setToken(tok);
    setUser(u);
    defaultViewDecided.current = false;
  }, []);

  const handleLogout = useCallback(() => {
    // Best-effort server-side session invalidation before dropping the local token.
    void apiLogout().catch(() => {
      /* offline or already-expired session: local logout still proceeds */
    });
    storeToken(null, null);
    setToken(null);
    setUser(null);
    setWorkspaces([]);
    setInvestigations([]);
    setGraph({ nodes: [], edges: [], truncated: false });
    setEvidence([]);
    setSelectedNodeId(null);
    setSelectedEdgeId(null);
    setExpandedId(null);
    setView("overview");
    defaultViewDecided.current = false;
  }, []);

  /* ----- persistence ----- */
  useEffect(() => {
    try {
      if (workspaceId) window.localStorage.setItem("trace_workspace_id", workspaceId);
    } catch {
      /* ignore */
    }
  }, [workspaceId]);
  useEffect(() => {
    try {
      if (investigationId) window.localStorage.setItem("trace_investigation_id", investigationId);
      else window.localStorage.removeItem("trace_investigation_id");
    } catch {
      /* ignore */
    }
  }, [investigationId]);

  /* ----- health polling ----- */
  useEffect(() => {
    if (!token) return;
    let cancelled = false;
    const tick = async () => {
      const h = await checkHealth();
      if (!cancelled) setHealth(h);
    };
    tick();
    const id = setInterval(tick, 30000);
    return () => {
      cancelled = true;
      clearInterval(id);
    };
  }, [token]);

  /* ----- workspaces ----- */
  const loadWorkspaces = useCallback(async (): Promise<any[]> => {
    const list = await listWorkspaces();
    setWorkspaces(list);
    return list;
  }, []);

  useEffect(() => {
    if (!token) return;
    let cancelled = false;
    loadWorkspaces()
      .then((list) => {
        if (cancelled) return;
        setWorkspaceId((cur) => {
          let stored: string | null = null;
          try {
            stored = window.localStorage.getItem("trace_workspace_id");
          } catch {
            /* ignore */
          }
          const wanted = cur || stored;
          if (wanted && list.some((w) => String(w.id) === wanted)) return wanted;
          return list.length ? String(list[0].id) : null;
        });
      })
      .catch(() => {
        if (!cancelled) setWorkspaces([]);
      });
    return () => {
      cancelled = true;
    };
  }, [token, loadWorkspaces]);

  const handleCreateWorkspace = useCallback(
    async (name: string) => {
      const created: any = await createWorkspace(name);
      const list = await loadWorkspaces().catch(() => [] as any[]);
      const nid =
        (created && created.id ? String(created.id) : null) ??
        (list.find((w) => w.name === name)?.id ? String(list.find((w) => w.name === name)!.id) : null) ??
        (list.length ? String(list[0].id) : null);
      if (nid) setWorkspaceId(nid);
    },
    [loadWorkspaces]
  );

  /* ----- investigations ----- */
  const loadInvestigations = useCallback(async () => {
    if (!workspaceId) {
      setInvestigations([]);
      return;
    }
    setInvLoading(true);
    setInvError("");
    try {
      const list = await listInvestigations(workspaceId);
      setInvestigations(list);
      setInvestigationId((cur) => {
        if (cur && list.some((i) => String(i.id) === cur)) return cur;
        return null;
      });
    } catch (e) {
      setInvError(e instanceof Error ? e.message : "Failed to load investigations");
      setInvestigations([]);
    } finally {
      setInvLoading(false);
    }
  }, [workspaceId]);

  useEffect(() => {
    if (token) loadInvestigations();
  }, [token, loadInvestigations]);

  /* ----- graph + evidence ----- */
  const [includeLeaves, setIncludeLeaves] = useState(false);
  const loadGraph = useCallback(async (leaves?: boolean) => {
    const inc = leaves ?? includeLeaves;
    if (!workspaceId) {
      setGraph({ nodes: [], edges: [], truncated: false });
      return;
    }
    setGraphLoading(true);
    setGraphError("");
    try {
      const g = await getGraph({
        workspace_id: workspaceId,
        investigation_id: investigationId,
        limit: 500,
        aggregate_leaves: !inc,
      });
      setGraph(g);
      if (!defaultViewDecided.current) {
        defaultViewDecided.current = true;
        if (!userNavigated.current && g.nodes.length > 0) setView("graph");
      }
    } catch (e) {
      setGraphError(e instanceof Error ? e.message : "Failed to load graph");
    } finally {
      setGraphLoading(false);
    }
  }, [workspaceId, investigationId, includeLeaves]);

  const loadEvidence = useCallback(async () => {
    if (!workspaceId) {
      setEvidence([]);
      return;
    }
    try {
      const ev = await listEvidence({ workspace_id: workspaceId, limit: 500 });
      setEvidence(ev);
    } catch {
      setEvidence((prev) => prev);
    }
  }, [workspaceId]);

  useEffect(() => {
    if (token && workspaceId) {
      loadGraph();
      loadEvidence();
    }
  }, [token, workspaceId, investigationId, loadGraph, loadEvidence]);

  /* reset selection when scope changes */
  const scopeKey = `${workspaceId ?? ""}|${investigationId ?? ""}`;
  const prevScope = useRef(scopeKey);
  useEffect(() => {
    if (prevScope.current !== scopeKey) {
      prevScope.current = scopeKey;
      setSelectedNodeId(null);
      setSelectedEdgeId(null);
      setExpandedId(null);
      setCutoff(null);
      setFocusEvidenceId(null);
      setEntityDetail(null);
    }
  }, [scopeKey]);

  /* ----- entity detail fetch ----- */
  useEffect(() => {
    if (!token || !selectedNodeId) {
      setEntityDetail(null);
      setDetailError("");
      return;
    }
    let cancelled = false;
    setDetailLoading(true);
    setDetailError("");
    getEntity(selectedNodeId)
      .then((d) => {
        if (!cancelled) setEntityDetail(d);
      })
      .catch((e) => {
        if (!cancelled) {
          setEntityDetail(null);
          setDetailError(e instanceof Error ? e.message : "detail unavailable");
        }
      })
      .finally(() => !cancelled && setDetailLoading(false));
    return () => {
      cancelled = true;
    };
  }, [token, selectedNodeId]);

  /* ----- derived panel data ----- */
  const nodesById = useMemo(() => new Map(graph.nodes.map((n) => [n.id, n])), [graph.nodes]);
  const evidenceById = useMemo(() => {
    const m = new Map<string, EvidenceItem>();
    for (const ev of evidence) {
      const id = evId(ev);
      if (id) m.set(id, ev);
    }
    return m;
  }, [evidence]);

  const selectedNode = useMemo(() => {
    if (!selectedNodeId) return null;
    const g = nodesById.get(selectedNodeId);
    const d = entityDetail;
    if (g) {
      return {
        ...g,
        label: String(pick(d, ["label", "name"]) ?? g.label),
        confidence: typeof d?.confidence === "number" ? d.confidence : g.confidence,
        verification: d?.verification ?? g.verification ?? null,
        meta: { ...(g.meta || {}), ...((d?.meta as any) || {}) },
      };
    }
    if (d && typeof d === "object") {
      return {
        id: String(d.id ?? selectedNodeId),
        label: String(pick(d, ["label", "name"]) ?? selectedNodeId),
        type: String(pick(d, ["type", "entity_type"]) ?? "entity"),
        confidence: typeof d.confidence === "number" ? d.confidence : null,
        verification: d.verification ?? null,
        meta: (d.meta && typeof d.meta === "object" ? d.meta : {}) as Record<string, any>,
      };
    }
    return {
      id: selectedNodeId,
      label: selectedNodeId,
      type: "entity",
      confidence: null,
      verification: null,
      meta: {},
    };
  }, [selectedNodeId, nodesById, entityDetail]);

  const evidenceForNode = useMemo(() => {
    if (!selectedNodeId) return [] as EvidenceItem[];
    const incidentIds = new Set<string>();
    for (const e of graph.edges) {
      if (e.source === selectedNodeId || e.target === selectedNodeId)
        for (const id of e.evidence_ids) incidentIds.add(id);
    }
    const detailIds = new Set<string>();
    const dEv = (entityDetail as any)?.evidence;
    if (Array.isArray(dEv))
      for (const x of dEv) detailIds.add(String(typeof x === "object" ? x?.id ?? x?.evidence_id ?? "" : x));
    const dIds = (entityDetail as any)?.evidence_ids;
    if (Array.isArray(dIds)) for (const x of dIds) detailIds.add(String(x));

    const matched = evidence.filter((ev) => {
      const id = evId(ev);
      return (
        evEntityIds(ev).includes(selectedNodeId) ||
        (id !== "" && incidentIds.has(id)) ||
        (id !== "" && detailIds.has(id))
      );
    });
    // Evidence known only by id (not loaded): surface stubs so citations/edges still resolve.
    const seen = new Set(matched.map((ev) => evId(ev)));
    const stubs: EvidenceItem[] = [];
    for (const id of [...incidentIds, ...detailIds]) {
      if (id && !seen.has(id) && !evidenceById.has(id)) stubs.push({ id });
    }
    return [...matched, ...stubs];
  }, [selectedNodeId, graph.edges, evidence, evidenceById, entityDetail]);

  const selectedEdge = useMemo(
    () => graph.edges.find((e) => e.id === selectedEdgeId) ?? null,
    [graph.edges, selectedEdgeId]
  );

  /* ----- cross-view actions ----- */
  const onCollected = useCallback(
    (msg: string) => {
      setToast(msg);
      loadGraph();
      loadEvidence();
    },
    [loadGraph, loadEvidence]
  );

  const openNodeInGraph = useCallback((n: OpenNode) => {
    if (!n.id) return;
    setSelectedNodeId(n.id);
    setSelectedEdgeId(null);
    setExpandedId(null);
    setFocusRequest({ id: n.id, nonce: Date.now() });
    goView("graph");
  }, [goView]);

  const openEvidence = useCallback(
    (id: string | null) => {
      setFocusEvidenceId(id);
      goView("evidence");
    },
    [goView]
  );

  const openInvestigationInGraph = useCallback(
    (id: string) => {
      setInvestigationId(id);
      goView("graph");
    },
    [goView]
  );

  const panelCb: PanelCallbacks = useMemo(
    () => ({
      onSelectNode: (id) => {
        setSelectedNodeId(id);
        setSelectedEdgeId(null);
      },
      onSelectEdge: (id) => {
        setSelectedEdgeId(id);
        if (id) setSelectedNodeId(null);
      },
      onClose: () => {
        setSelectedNodeId(null);
        setSelectedEdgeId(null);
        setExpandedId(null);
      },
      onExpandNode: (id) => setExpandedId(id),
      onCenterNode: (id) => setFocusRequest({ id, nonce: Date.now() }),
      onOpenEvidence: (id) => openEvidence(id),
    }),
    [openEvidence]
  );

  /* ----- render gates ----- */
  if (booting) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#0A0A0A]" role="status" aria-label="Loading TRACE">
        <span className="trace-pulse text-sm tracking-[0.3em] text-[#9A978E]">TRACE</span>
      </div>
    );
  }

  if (!token) return <AuthGate onAuthed={handleAuthed} />;

  const showPanel = view === "graph" && (selectedNode !== null || selectedEdge !== null);
  const userEmail = pick(user, ["email", "name"]) ?? "Signed in";

  return (
    <div className="flex h-screen overflow-hidden bg-[#0A0A0A] text-[#EDEDE8]">
      {/* icon rail */}
      <nav aria-label="Primary sections" className={`flex w-14 shrink-0 flex-col items-center border-r border-[#262626] bg-[#0D0D0D] py-2 ${navOpen ? "lg:hidden" : ""}`}>
        <span
          title="TRACE — Investigation Workstation"
          aria-label="TRACE"
          className="mb-3 flex h-9 w-9 items-center justify-center border border-[#2E2E2E] bg-[#141414] text-sm font-bold text-white"
        >
          T<span className="text-[#1E9BF0]">.</span>
        </span>
        <div className="flex flex-col items-center gap-1">
          {ALL_NAV.filter((item) => navVisible(item.id)).map((item) => {
            const Icon = item.icon;
            const active = view === item.id;
            return (
              <button
                key={item.id}
                type="button"
                title={item.label}
                aria-label={item.label}
                aria-current={active ? "page" : undefined}
                onClick={() => goView(item.id)}
                className={`relative flex h-10 w-10 items-center justify-center ${active ? "text-white" : "text-[#8A867D] hover:text-white"}`}
              >
                {active ? <span aria-hidden className="absolute inset-y-1 left-0 w-0.5 bg-[#1E9BF0]" /> : null}
                <Icon size={19} aria-hidden strokeWidth={active ? 2.2 : 1.8} />
              </button>
            );
          })}
        </div>
        <div className="mt-auto flex flex-col items-center gap-1">
          <button
            type="button"
            title={navOpen ? "Collapse section list" : "Expand section list"}
            aria-label={navOpen ? "Collapse section list" : "Expand section list"}
            aria-expanded={navOpen}
            onClick={() => setNavOpen((o) => !o)}
            className="hidden h-10 w-10 items-center justify-center text-[#8A867D] hover:text-white lg:flex"
          >
            {navOpen ? <PanelLeftClose size={18} aria-hidden /> : <PanelLeftOpen size={18} aria-hidden />}
          </button>
          <button
            type="button"
            title="Sign out"
            aria-label="Sign out"
            onClick={handleLogout}
            className="flex h-10 w-10 items-center justify-center text-[#8A867D] hover:text-white"
          >
            <LogOut size={18} aria-hidden />
          </button>
        </div>
      </nav>

      {/* expandable section list (lg+) */}
      {navOpen ? (
        <div className="hidden w-[208px] shrink-0 flex-col border-r border-[#262626] bg-[#0F0F0F] lg:flex">
          <div className="flex items-start justify-between border-b border-[#222222] px-3.5 py-3">
            <div>
              <p className="text-[13px] font-bold tracking-[0.18em] text-white">
                TRACE<span className="text-[#1E9BF0]">.</span>
              </p>
              <p className="micro-label mt-0.5">Investigation workstation</p>
            </div>
            <button
              type="button"
              title="Collapse section list"
              aria-label="Collapse section list"
              aria-expanded={true}
              onClick={() => setNavOpen(false)}
              className="hidden h-8 w-8 items-center justify-center text-[#8A867D] hover:text-white lg:flex"
            >
              <PanelLeftClose size={17} aria-hidden />
            </button>
          </div>
          <div className="flex-1 space-y-5 overflow-y-auto px-2 py-3">
            {NAV_GROUPS.map((group) => {
              const items = group.items.filter((i) => navVisible(i.id));
              if (!items.length) return null;
              return (
              <div key={group.title}>
                <p className="micro-label px-2 pb-1.5">{group.title}</p>
                <div className="space-y-0.5">
                  {items.map((item) => {
                    const Icon = item.icon;
                    const active = view === item.id;
                    return (
                      <button
                        key={item.id}
                        type="button"
                        aria-current={active ? "page" : undefined}
                        onClick={() => goView(item.id)}
                        className={`relative flex h-8 w-full items-center gap-2.5 px-2.5 text-[13px] ${
                          active ? "bg-[#171717] font-medium text-white" : "text-[#B8B5AC] hover:bg-[#141414] hover:text-white"
                        }`}
                      >
                        {active ? <span aria-hidden className="absolute inset-y-1 left-0 w-0.5 bg-[#1E9BF0]" /> : null}
                        <Icon size={15} aria-hidden className={active ? "text-[#7FC4F5]" : "text-[#8A867D]"} />
                        {item.label}
                      </button>
                    );
                  })}
                </div>
              </div>
              );
            })}
          </div>
          <div className="border-t border-[#222222] px-3.5 py-2.5">
            <StatusDot ok={health === null ? null : health.ok} label={health === null ? "API …" : health.ok ? "API connected" : "API unreachable"} />
            <p className="tnum mt-1 truncate text-[10px] text-[#6E6B63]" title={apiBase()}>
              {apiBase()}
            </p>
          </div>
        </div>
      ) : null}

      {/* main column */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex h-12 shrink-0 items-center gap-3 border-b border-[#262626] bg-[#0D0D0D] px-3">
          <div className="min-w-0 lg:hidden">
            <p className="truncate text-sm font-semibold text-white">{viewLabel(view)}</p>
          </div>
          <p className="micro-label hidden shrink-0 lg:block" aria-label={`Current section: ${viewLabel(view)}`}>
            {viewLabel(view)}
          </p>

          <label className="sr-only" htmlFor="ws-select">Workspace</label>
          {workspaces.length ? (
            <select
              id="ws-select"
              value={workspaceId ?? ""}
              onChange={(e) => setWorkspaceId(e.target.value || null)}
              className="h-8 max-w-[190px] border border-[#2A2A2A] bg-[#141414] px-2 text-xs text-[#EDEDE8]"
              title="Active workspace"
            >
              <option value="">Workspace…</option>
              {workspaces.map((w) => (
                <option key={String(w.id)} value={String(w.id)}>
                  {String(w.name ?? w.id)}
                </option>
              ))}
            </select>
          ) : (
            <button
              type="button"
              onClick={() => goView("overview")}
              className="h-8 border border-[#4A4224] bg-[#1D1A0E] px-2.5 text-xs text-[#D8C77E]"
            >
              Create a workspace
            </button>
          )}

          <label className="sr-only" htmlFor="inv-select">Investigation</label>
          <select
            id="inv-select"
            value={investigationId ?? ""}
            onChange={(e) => setInvestigationId(e.target.value || null)}
            disabled={!workspaceId}
            className="h-8 max-w-[210px] border border-[#2A2A2A] bg-[#141414] px-2 text-xs text-[#EDEDE8] disabled:opacity-40"
            title="Active investigation (graph context)"
          >
            <option value="">All investigations</option>
            {investigations.map((inv) => (
              <option key={String(inv.id)} value={String(inv.id)}>
                {String(inv.title ?? inv.name ?? inv.id)}
              </option>
            ))}
          </select>

          <div className="ml-auto flex items-center gap-3">
            <span className="hidden sm:block">
              <StatusDot ok={health === null ? null : health.ok} label={health === null ? "API …" : health.ok ? "API online" : "API offline"} />
            </span>
            <button
              type="button"
              onClick={toggleSimple}
              title={simpleMode ? "Expert mode: show every console section" : "Guide mode: only the essentials"}
              aria-pressed={simpleMode}
              className="hidden items-center gap-1.5 border border-[#2A2A2A] bg-[#141414] px-2 py-1 text-[11px] text-[#B8B5AC] hover:border-[#1E9BF0] hover:text-white sm:flex"
            >
              {simpleMode ? "Expert mode" : "Guide: Simple"}
            </button>
            <span className="hidden max-w-[180px] truncate text-xs text-[#9A978E] xl:block" title={String(userEmail)}>
              {String(userEmail)}
            </span>
            <button
              type="button"
              onClick={handleLogout}
              aria-label="Sign out"
              title="Sign out"
              className="flex h-8 w-8 items-center justify-center border border-[#2A2A2A] text-[#B8B5AC] hover:text-white lg:hidden"
            >
              <LogOut size={14} aria-hidden />
            </button>
          </div>
        </header>

        {toast ? (
          <div className="flex items-center justify-between gap-3 border-b border-[#274435] bg-[#0F1D16] px-3 py-2 text-xs text-[#96C9AE]" role="status">
            <span className="min-w-0 truncate">{toast}</span>
            <button type="button" onClick={() => setToast("")} aria-label="Dismiss notification" className="shrink-0 text-[#96C9AE] hover:text-white">
              <X size={14} aria-hidden />
            </button>
          </div>
        ) : null}

        <main className="flex min-h-0 flex-1 flex-col">
          {view === "graph" ? (
            <div className="flex min-h-0 flex-1">
              <div className="flex min-w-0 flex-1 flex-col">
                <GraphView
                  nodes={graph.nodes}
                  edges={graph.edges}
                  truncated={graph.truncated}
                  loading={graphLoading}
                  error={graphError}
                  selectedNodeId={selectedNodeId}
                  selectedEdgeId={selectedEdgeId}
                  onSelectNode={setSelectedNodeId}
                  onSelectEdge={setSelectedEdgeId}
                  expandedId={expandedId}
                  onExpandNode={setExpandedId}
                  focusRequest={focusRequest}
                  evidence={evidence}
                  cutoff={cutoff}
                  onCutoffChange={setCutoff}
                  onEvidenceClick={(id) => openEvidence(id)}
                  onRefresh={() => void loadGraph(includeLeaves)}
                  onRetry={() => void loadGraph(includeLeaves)}
                  onGoCollect={() => goView("overview")}
                  requestsInFlight={inFlightCount > 0}
                  onIncludeLeavesChange={(inc) => {
                    setIncludeLeaves(inc);
                    void loadGraph(inc);
                  }}
                />
              </div>
              {showPanel ? (
                <div className="fixed inset-y-0 right-0 z-40 w-[86vw] max-w-[360px] shadow-2xl lg:static lg:z-auto lg:w-[340px] lg:max-w-none lg:shadow-none shrink-0">
                  {selectedEdge ? (
                    <EdgePanel
                      edge={selectedEdge}
                      nodesById={nodesById}
                      evidenceById={evidenceById}
                      workspaceId={workspaceId}
                      investigationId={investigationId}
                      onCollected={onCollected}
                      cb={panelCb}
                    />
                  ) : selectedNode ? (
                    <EntityPanel
                      node={selectedNode}
                      detail={entityDetail}
                      detailLoading={detailLoading}
                      detailError={detailError}
                      nodesById={nodesById}
                      edges={graph.edges}
                      evidenceForNode={evidenceForNode}
                      workspaceId={workspaceId}
                      investigationId={investigationId}
                      inCurrentGraph={nodesById.has(selectedNode.id)}
                      onCollected={onCollected}
                      cb={panelCb}
                    />
                  ) : null}
                </div>
              ) : null}
            </div>
          ) : (
            <div className="min-h-0 flex-1 overflow-y-auto">
              {view === "overview" ? (
                <OverviewView
                  workspaceId={workspaceId}
                  workspaces={workspaces}
                  onWorkspaceChange={(id) => setWorkspaceId(id || null)}
                  onCreateWorkspace={handleCreateWorkspace}
                  investigations={investigations}
                  investigationId={investigationId}
                  onInvestigationChange={setInvestigationId}
                  onCollected={onCollected}
                  onOpenGraph={() => goView("graph")}
                  simpleGuide={simpleMode}
                />
              ) : view === "search" ? (
                <SearchView workspaceId={workspaceId} investigationId={investigationId} onOpenInGraph={openNodeInGraph} onGoOverview={() => goView("overview")} />
              ) : view === "investigations" ? (
                <InvestigationsView
                  workspaceId={workspaceId}
                  investigations={investigations}
                  loading={invLoading}
                  error={invError}
                  onRefresh={loadInvestigations}
                  activeId={investigationId}
                  onSelectActive={setInvestigationId}
                  onOpenInGraph={openInvestigationInGraph}
                  onGoOverview={() => goView("overview")}
                />
              ) : view === "entities" ? (
                <EntitiesView workspaceId={workspaceId} investigationId={investigationId} onOpenInGraph={openNodeInGraph} onCollected={onCollected} onGoOverview={() => goView("overview")} />
              ) : view === "threat" ? (
                <ThreatIntelView workspaceId={workspaceId} investigationId={investigationId} onCollected={onCollected} onGoOverview={() => goView("overview")} />
              ) : view === "monitoring" ? (
                <MonitoringView workspaceId={workspaceId} investigationId={investigationId} onGoOverview={() => goView("overview")} />
              ) : view === "evidence" ? (
                <EvidenceView workspaceId={workspaceId} focusId={focusEvidenceId} onClearFocus={() => setFocusEvidenceId(null)} onGoOverview={() => goView("overview")} investigations={investigations} />
              ) : view === "copilot" ? (
                <CopilotView
                  workspaceId={workspaceId}
                  investigationId={investigationId}
                  investigations={investigations}
                  onInvestigationChange={setInvestigationId}
                  onOpenEvidence={openEvidence}
                  onGoOverview={() => goView("overview")}
                />
              ) : view === "reports" ? (
                <ReportsView workspaceId={workspaceId} investigations={investigations} onGoOverview={() => goView("overview")} />
              ) : view === "sources" ? (
                <SourcesView />
              ) : view === "control" ? (
                <ControlView workspaceId={workspaceId} user={user} onGoOverview={() => goView("overview")} />
              ) : view === "audit" ? (
                <AuditView workspaceId={workspaceId} onGoOverview={() => goView("overview")} />
              ) : null}
            </div>
          )}
        </main>
      </div>
    </div>
  );
}
