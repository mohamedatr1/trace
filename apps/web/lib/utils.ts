import { pick, type GraphNode, type EvidenceItem } from "./api";

/** Normalise a confidence value: >1 is treated as a percentage. */
export function conf01(v: unknown): number | null {
  if (typeof v !== "number" || Number.isNaN(v)) return null;
  if (v > 1) return Math.min(1, v / 100);
  return Math.max(0, Math.min(1, v));
}

export function fmtConf(v: unknown): string {
  const c = conf01(v);
  if (c === null) return "—";
  return `${Math.round(c * 100)}%`;
}

export function confLabel(v: unknown): string {
  const c = conf01(v);
  if (c === null) return "not reported";
  if (c >= 0.8) return "high";
  if (c >= 0.5) return "moderate";
  if (c >= 0.25) return "low";
  return "very low";
}

export function fmtDate(v: unknown): string {
  if (!v && v !== 0) return "—";
  const d = v instanceof Date ? v : new Date(v as any);
  if (Number.isNaN(d.getTime())) return String(v);
  return d.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function fmtDateShort(v: unknown): string {
  if (!v && v !== 0) return "—";
  const d = v instanceof Date ? v : new Date(v as any);
  if (Number.isNaN(d.getTime())) return String(v);
  return d.toLocaleDateString(undefined, { month: "short", day: "2-digit", year: "numeric" });
}

export function toDate(v: unknown): Date | null {
  if (!v) return null;
  const d = v instanceof Date ? v : new Date(v as any);
  return Number.isNaN(d.getTime()) ? null : d;
}

export function trunc(s: string, n: number): string {
  const str = String(s ?? "");
  return str.length > n ? `${str.slice(0, n - 1)}…` : str;
}

export function shortHash(v: unknown, n = 12): string {
  if (!v) return "—";
  const s = String(v);
  return s.length > n ? `${s.slice(0, n)}…` : s;
}

export function stringifyVal(v: any): string {
  if (v === null || v === undefined) return "—";
  if (typeof v === "string") return v;
  if (typeof v === "number" || typeof v === "boolean") return String(v);
  try {
    return JSON.stringify(v, null, 2);
  } catch {
    return String(v);
  }
}

export function prettyKey(k: string): string {
  return k
    .replace(/_/g, " ")
    .replace(/([a-z])([A-Z])/g, "$1 $2")
    .replace(/^./, (c) => c.toUpperCase());
}

/* ---------- evidence field accessors (contract is loose) ---------- */

export function evId(ev: EvidenceItem): string {
  return String(pick(ev, ["id", "evidence_id", "_id"]) ?? "");
}

export function evHash(ev: EvidenceItem): string {
  return String(pick(ev, ["hash", "content_hash", "sha256", "digest"]) ?? "");
}

export function evSource(ev: EvidenceItem): string {
  return String(
    pick(ev, ["source_id", "source", "source_name", "provider", "collector"]) ?? "—"
  );
}

export function evTimeRaw(ev: EvidenceItem): any {
  return pick(ev, ["collected_at", "created_at", "timestamp", "fetched_at", "seen_at", "time"]);
}

export function evTime(ev: EvidenceItem): Date | null {
  return toDate(evTimeRaw(ev));
}

export function evExcerpt(ev: EvidenceItem): string {
  const v = pick(ev, ["raw_excerpt", "excerpt", "summary", "content", "text", "title", "record", "data"]);
  if (v === undefined) return "";
  return typeof v === "string" ? v : stringifyVal(v);
}

export function evInvestigation(ev: EvidenceItem): string {
  return String(pick(ev, ["investigation_id", "investigation"]) ?? "—");
}

export function evEntityIds(ev: EvidenceItem): string[] {
  const out = new Set<string>();
  const single = pick(ev, ["entity_id", "target_entity_id", "node_id"]);
  if (single) out.add(String(single));
  for (const k of ["entity_ids", "entities", "related_entity_ids"]) {
    const arr = ev?.[k];
    if (Array.isArray(arr)) {
      for (const x of arr) out.add(String(typeof x === "object" ? x?.id ?? x : x));
    }
  }
  return [...out];
}

/* ---------- node helpers ---------- */

export function nodeTime(n: GraphNode): Date | null {
  const meta: any = n.meta || {};
  return (
    toDate(meta.first_seen) ||
    toDate(meta.firstSeen) ||
    toDate(pick(n, ["first_seen", "created_at"])) ||
    toDate(meta.created_at) ||
    toDate(meta.last_seen) ||
    toDate(meta.lastSeen) ||
    toDate(pick(n, ["last_seen"]))
  );
}

export function nodeFirstSeen(n: GraphNode): any {
  const meta: any = n.meta || {};
  return pick(n, ["first_seen"]) ?? meta.first_seen ?? meta.firstSeen ?? meta.created_at ?? pick(n, ["created_at"]);
}

export function nodeLastSeen(n: GraphNode): any {
  const meta: any = n.meta || {};
  return pick(n, ["last_seen"]) ?? meta.last_seen ?? meta.lastSeen ?? meta.updated_at ?? pick(n, ["updated_at"]);
}

export function typeColor(type: string): string {
  const t = (type || "").toLowerCase();
  if (t.includes("vulnerab") || t.includes("cve") || t.includes("threat")) return "#CD5C5C";
  if (t.includes("event") || t.includes("document") || t.includes("doc")) return "#C9B458";
  if (t.includes("evidence")) return "#D8D5CC";
  if (t.includes("certificat")) return "#C9B458";
  if (t.includes("person") || t.includes("individual")) return "#A8A29E";
  if (t.includes("organization") || t.includes("company") || t.includes("org")) return "#2D9CDB";
  if (t.includes("domain")) return "#4895EF";
  if (t.includes("url") || t.includes("website")) return "#7FB069";
  if (t.includes("phone") || t.includes("telephone")) return "#4ECDC4";
  if (t.includes("crypto") || t.includes("bitcoin") || t.includes("wallet")) return "#F7931A";
  if (t.includes("service") || t.includes("port")) return "#9B7EBD";
  if (t.includes("email") || t.includes("mail")) return "#E56B6F";
  if (t.includes("location") || t.includes("geo")) return "#7FC4F5";
  if (t.includes("identifier") || t.includes("tracking")) return "#B8B5AC";
  if (t.includes("ip") || t.includes("host") || t.includes("server") || t.includes("address"))
    return "#8A94A6";
  return "#8A94A6";
}

export function downloadFile(filename: string, content: string | Blob, mime: string) {
  const blob =
    content instanceof Blob ? content : new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 800);
}

export function escapeHtml(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}
