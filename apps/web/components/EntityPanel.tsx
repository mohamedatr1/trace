"use client";

import { useState } from "react";
import { Crosshair, Eye, FileText, Radar, X } from "lucide-react";
import type { EvidenceItem, GraphEdge, GraphNode } from "@/lib/api";
import { collect, createWatch, mergeEntities, pick, searchEntities } from "@/lib/api";
import {
  confLabel,
  evId,
  evSource,
  evTimeRaw,
  fmtConf,
  fmtDate,
  nodeFirstSeen,
  nodeLastSeen,
  prettyKey,
  shortHash,
  stringifyVal,
  trunc,
  typeColor,
} from "@/lib/utils";
import { btnSmall, Chip } from "./ui";

export interface PanelCallbacks {
  onSelectNode: (id: string) => void;
  onSelectEdge: (id: string) => void;
  onClose: () => void;
  onExpandNode: (id: string) => void;
  onCenterNode: (id: string) => void;
  onOpenEvidence: (evidenceId: string | null) => void;
}

function PanelShell({
  eyebrow,
  children,
  onClose,
}: {
  eyebrow: string;
  children: React.ReactNode;
  onClose: () => void;
}) {
  return (
    <aside
      aria-label={eyebrow}
      className="flex h-full min-h-0 w-full flex-col border-l border-[#262626] bg-[#111111]"
    >
      <div className="flex items-center justify-between border-b border-[#262626] px-3 py-2">
        <span className="micro-label">{eyebrow}</span>
        <button
          type="button"
          onClick={onClose}
          aria-label="Close details panel"
          className="flex h-7 w-7 items-center justify-center border border-[#2A2A2A] text-[#B8B5AC] hover:bg-[#1A1A1A] hover:text-white"
        >
          <X size={14} aria-hidden />
        </button>
      </div>
      <div className="min-h-0 flex-1 overflow-y-auto">{children}</div>
    </aside>
  );
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section className="border-b border-[#222222] px-3 py-3">
      <h3 className="micro-label mb-2">{title}</h3>
      {children}
    </section>
  );
}

function AttrTable({ rows }: { rows: Array<[string, any]> }) {
  if (!rows.length)
    return <p className="text-xs text-[#9A978E]">No attributes reported for this entity.</p>;
  return (
    <table className="w-full border-collapse text-xs">
      <tbody>
        {rows.map(([k, v]) => (
          <tr key={k} className="border-b border-[#1E1E1E] last:border-0">
            <td className="w-[38%] py-1.5 pr-2 align-top text-[#9A978E]">{prettyKey(k)}</td>
            <td className="break-words py-1.5 align-top text-[#EDEDE8]">{stringifyVal(v)}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

/** Shared "start collection on this target" action with real result surface. */
function CollectOnTarget({
  target,
  workspaceId,
  investigationId,
  onCollected,
  sources,
  label,
}: {
  target: string;
  workspaceId: string | null;
  investigationId: string | null;
  onCollected: (msg: string) => void;
  sources?: string[];
  label?: string;
}) {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [done, setDone] = useState("");

  async function run() {
    if (!workspaceId) {
      setErr("No workspace selected — pick one in the header first.");
      return;
    }
    setBusy(true);
    setErr("");
    setDone("");
    try {
      const r = await collect({
        workspace_id: workspaceId,
        investigation_id: investigationId,
        target,
        ...(sources && sources.length ? { sources } : {}),
      });
      const srcCount = r.sources?.length ?? 0;
      const evCount = r.evidence_ids?.length ?? 0;
      const msg = `Run ${r.run_id ?? "—"}: ${srcCount} source${srcCount === 1 ? "" : "s"} responded, ${evCount} evidence item${evCount === 1 ? "" : "s"} stored.`;
      setDone(msg);
      onCollected(msg);
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Collection failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div>
      <button
        type="button"
        onClick={run}
        disabled={busy || !target}
        className={`${btnSmall} w-full border-[#1E3E57] bg-[#0E1D29] text-[#7FC4F5] hover:bg-[#12293C]`}
      >
        <Radar size={13} aria-hidden /> {busy ? "Collecting…" : label ?? `Start collection on “${trunc(target, 26)}”`}
      </button>
      {err ? (
        <p role="alert" className="mt-2 text-[11px] text-[#E5A49D]">
          {err}
        </p>
      ) : null}
      {done ? (
        <p role="status" className="mt-2 text-[11px] text-[#96C9AE]">
          {done}
        </p>
      ) : null}
    </div>
  );
}

/** "Watch this entity" — registers a monitoring watch on the transform target. */
function WatchOnTarget({
  target,
  workspaceId,
  onCollected,
}: {
  target: string;
  workspaceId: string | null;
  onCollected: (msg: string) => void;
}) {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [done, setDone] = useState("");

  async function run() {
    if (!workspaceId) {
      setErr("No workspace selected — pick one in the header first.");
      return;
    }
    setBusy(true);
    setErr("");
    setDone("");
    try {
      await createWatch({ workspace_id: workspaceId, target });
      const msg = `Now watching “${trunc(target, 40)}” — changes will raise alerts in Monitoring.`;
      setDone(msg);
      onCollected(msg);
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Could not create watch");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div>
      <button
        type="button"
        onClick={run}
        disabled={busy || !target}
        className={`${btnSmall} w-full border-[#2E3B26] bg-[#121A0E] text-[#B9D99A] hover:bg-[#1A2614]`}
      >
        <Eye size={13} aria-hidden /> {busy ? "Adding watch…" : "Watch this entity"}
      </button>
      {err ? (
        <p role="alert" className="mt-2 text-[11px] text-[#E5A49D]">
          {err}
        </p>
      ) : null}
      {done ? (
        <p role="status" className="mt-2 text-[11px] text-[#96C9AE]">
          {done}
        </p>
      ) : null}
    </div>
  );
}

/** Merge this entity into another entity found by label search. */
function MergeIntoEntity({
  node,
  workspaceId,
  onCollected,
  onClose,
}: {
  node: GraphNode;
  workspaceId: string | null;
  onCollected: (msg: string) => void;
  onClose: () => void;
}) {
  const [q, setQ] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [done, setDone] = useState("");

  async function run() {
    if (!workspaceId) {
      setErr("No workspace selected — pick one in the header first.");
      return;
    }
    if (!q.trim()) {
      setErr("Type the label of the entity to merge into first.");
      return;
    }
    setBusy(true);
    setErr("");
    setDone("");
    try {
      const results = await searchEntities({ q: q.trim(), workspace_id: workspaceId });
      const match = (results ?? []).find((e: any) => {
        const id = String(pick(e, ["id", "entity_id"]) ?? "");
        return id && id !== node.id;
      });
      if (!match) {
        setErr(`No other entity matching “${trunc(q.trim(), 40)}” found in this workspace.`);
        return;
      }
      const targetId = String(pick(match, ["id", "entity_id"]) ?? "");
      const targetLabel = String(pick(match, ["label", "name", "title"]) ?? targetId);
      const r = await mergeEntities({
        workspace_id: workspaceId,
        source_id: node.id,
        target_id: targetId,
      });
      const msg = `Merged “${node.label}” into “${targetLabel}” — ${r.relationships_moved ?? 0} relationships moved, ${r.relationships_deduped ?? 0} deduped, ${r.meta_keys_merged ?? 0} meta keys merged.`;
      setDone(msg);
      onCollected(msg);
      onClose();
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Merge failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div>
      <p className="micro-label mb-1">Merge into…</p>
      <div className="flex gap-2">
        <input
          value={q}
          onChange={(e) => setQ(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") {
              e.preventDefault();
              void run();
            }
          }}
          placeholder="Merge into entity label…"
          aria-label="Merge into entity label"
          className="h-8 min-w-0 flex-1 border border-[#2A2A2A] bg-[#101010] px-2.5 text-xs text-[#EDEDE8] placeholder:text-[#5E5B54] focus:border-[#1E9BF0] focus:outline-none"
        />
        <button type="button" onClick={() => void run()} disabled={busy || !q.trim()} className={btnSmall}>
          {busy ? "Merging…" : "Merge"}
        </button>
      </div>
      {err ? (
        <p role="alert" className="mt-2 text-[11px] text-[#E5A49D]">
          {err}
        </p>
      ) : null}
      {done ? (
        <p role="status" className="mt-2 text-[11px] text-[#96C9AE]">
          {done}
        </p>
      ) : null}
    </div>
  );
}

/* ============================== entity panel ============================== */

export function EntityPanel({
  node,
  detail,
  detailLoading,
  detailError,
  nodesById,
  edges,
  evidenceForNode,
  workspaceId,
  investigationId,
  inCurrentGraph,
  onCollected,
  cb,
}: {
  node: GraphNode;
  detail: any | null;
  detailLoading: boolean;
  detailError: string;
  nodesById: Map<string, GraphNode>;
  edges: GraphEdge[];
  evidenceForNode: EvidenceItem[];
  workspaceId: string | null;
  investigationId: string | null;
  inCurrentGraph: boolean;
  onCollected: (msg: string) => void;
  cb: PanelCallbacks;
}) {
  const meta: Record<string, any> = {
    ...((node.meta as any) || {}),
    ...((detail?.meta as any) || {}),
  };
  const confidence = detail?.confidence ?? node.confidence ?? meta.confidence;
  const verification = detail?.verification ?? node.verification ?? meta.verification;
  const firstSeen = nodeFirstSeen(node) ?? pick(detail, ["first_seen", "created_at"]);
  const lastSeen = nodeLastSeen(node) ?? pick(detail, ["last_seen", "updated_at"]);

  const outEdges = edges.filter((e) => e.source === node.id);
  const inEdges = edges.filter((e) => e.target === node.id);

  // detail-provided relationships (used when the graph slice has none)
  const detailRels: any[] = Array.isArray(detail?.relationships)
    ? detail.relationships
    : Array.isArray(detail?.related_entities)
      ? detail.related_entities
      : [];

  const threatScore = pick(meta, ["threat_score", "risk_score", "threatScore"]) ?? pick(detail, ["threat_score", "risk_score"]);
  const threatLabel = pick(meta, ["threat_level", "risk_level"]) ?? pick(detail, ["threat_level", "severity"]);

  const attrRows: Array<[string, any]> = [];
  const skip = new Set([
    "id",
    "label",
    "name",
    "type",
    "entity_type",
    "confidence",
    "verification",
    "meta",
    "relationships",
    "related_entities",
    "evidence",
    "evidence_ids",
  ]);
  for (const [k, v] of Object.entries(meta)) {
    if (["confidence", "verification", "threat_score", "risk_score"].includes(k)) continue;
    attrRows.push([k, v]);
  }
  if (detail && typeof detail === "object") {
    for (const [k, v] of Object.entries(detail)) {
      if (skip.has(k) || v === undefined || v === null || typeof v === "object") continue;
      if (!attrRows.some(([ek]) => ek === k)) attrRows.push([k, v]);
    }
  }
  if (firstSeen && !attrRows.some(([k]) => k === "first_seen")) attrRows.unshift(["first_seen", fmtDate(firstSeen)]);
  if (lastSeen && !attrRows.some(([k]) => k === "last_seen")) attrRows.push(["last_seen", fmtDate(lastSeen)]);

  const labelOf = (id: string) => nodesById.get(id)?.label ?? id;

  // Maltego-style transform target: route the entity through the collector
  // that matches its SHAPE (bare person labels that are handles get the
  // "@" username trigger; services pivot on their IP).
  const transformTarget =
    node.type === "service" && meta.ip
      ? String(meta.ip)
      : node.type === "person" && /^[A-Za-z0-9_.\-]{3,32}$/.test(node.label.trim())
        ? `@${node.label.trim()}`
        : node.label;

  // Type-aware transform menu (Maltego-style): each entry runs only the
  // sources suited to this entity shape, against the transform target.
  const nodeType = (node.type || "").toLowerCase();
  const transforms: Array<{ label: string; sources: string[]; target: string }> =
    nodeType === "domain"
      ? [
          { label: "Passive subdomains", sources: ["crtsh", "passive_dns", "subdomain_enum", "wayback"], target: transformTarget },
          { label: "Host sweep", sources: ["dns", "host_probe", "internetdb"], target: transformTarget },
        ]
      : nodeType === "ip"
        ? [
            { label: "Active services", sources: ["host_probe"], target: transformTarget },
            { label: "Passive IP intel", sources: ["internetdb", "rdap", "asn_info", "ip_geo"], target: transformTarget },
          ]
        : nodeType === "person"
          ? [
              { label: "Username sweep", sources: ["username_check"], target: transformTarget },
              { label: "Public profile", sources: ["wikidata", "wikipedia", "github_org", "web_search"], target: node.label },
            ]
          : nodeType === "organization"
            ? [
                { label: "Corporate profile", sources: ["wikidata", "sec_edgar", "github_org", "domain_discovery"], target: transformTarget },
                { label: "Web presence", sources: ["web_search", "commoncrawl", "wayback", "crawler"], target: transformTarget },
              ]
            : nodeType === "email"
              ? [{ label: "Mail infrastructure", sources: ["dns", "mail_security"], target: transformTarget }]
              : nodeType === "url"
                ? [
                    { label: "Media metadata", sources: ["media_metadata"], target: transformTarget },
                    { label: "Tech fingerprint", sources: ["tech_fingerprint", "web_fetch"], target: transformTarget },
                  ]
                : [];
  const canWatch = ["domain", "ip", "crypto", "email", "person"].includes(nodeType);

  return (
    <PanelShell eyebrow="Selection · Entity" onClose={cb.onClose}>
      <div className="flex items-start gap-3 border-b border-[#222222] px-3 py-3">
        <span
          aria-hidden
          className="mt-0.5 flex h-11 w-11 shrink-0 items-center justify-center rounded-full text-[11px] font-bold text-[#0B0B0B]"
          style={{ background: typeColor(node.type) }}
        >
          {(node.label || "?").slice(0, 2).toUpperCase()}
        </span>
        <div className="min-w-0">
          <p className="break-words text-[15px] font-semibold leading-tight text-white">{node.label}</p>
          <div className="mt-1 flex flex-wrap items-center gap-1.5">
            <Chip tone="blue">{node.type}</Chip>
            {verification ? <Chip>{String(verification)}</Chip> : null}
            {!inCurrentGraph ? (
              <Chip tone="olive" title="This entity is not part of the currently loaded graph">
                not in current graph
              </Chip>
            ) : null}
          </div>
          <p className="tnum mt-1.5 break-all text-[10px] text-[#6E6B63]">{node.id}</p>
        </div>
      </div>

      <Section title="Confidence">
        <div className="flex items-end gap-3">
          <span className="tnum text-3xl font-semibold leading-none text-white">{fmtConf(confidence)}</span>
          <span className="pb-0.5 text-xs capitalize text-[#9A978E]">
            {confidence === null || confidence === undefined ? "no confidence reported by the API" : `${confLabel(confidence)} confidence`}
          </span>
        </div>
        {threatScore !== undefined && threatScore !== null ? (
          <p className="tnum mt-2 text-xs text-[#E5A49D]">
            Threat score: {stringifyVal(threatScore)}
            {threatLabel ? ` (${stringifyVal(threatLabel)})` : ""} — reported in entity metadata.
          </p>
        ) : null}
        {detailLoading ? <p className="mt-2 text-[11px] text-[#9A978E]">Loading full entity detail…</p> : null}
        {detailError ? <p className="mt-2 text-[11px] text-[#E5A49D]">Detail request failed: {detailError}</p> : null}
      </Section>

      <Section title="Attributes">
        <AttrTable rows={attrRows} />
      </Section>

      <Section title={`Relationships (${outEdges.length + inEdges.length + detailRels.length})`}>
        {outEdges.length + inEdges.length === 0 && detailRels.length === 0 ? (
          <p className="text-xs text-[#9A978E]">
            No relationships in the current graph slice.
            {inCurrentGraph ? " Try Expand connections or widen the graph limit." : " Load this entity in the graph to see its relationships."}
          </p>
        ) : null}
        {outEdges.length > 0 ? (
          <div className="mb-2">
            <p className="micro-label mb-1">Outgoing</p>
            <ul className="space-y-1">
              {outEdges.map((e) => (
                <li key={e.id}>
                  <button
                    type="button"
                    onClick={() => cb.onSelectNode(e.target)}
                    className="flex w-full items-center justify-between gap-2 border border-[#242424] bg-[#141414] px-2 py-1.5 text-left text-xs hover:border-[#1E9BF0]"
                  >
                    <span className="min-w-0 truncate text-[#EDEDE8]">
                      <span className="text-[#9A978E]">{e.type} →</span> {labelOf(e.target)}
                    </span>
                    <span className="tnum shrink-0 text-[#9A978E]">{fmtConf(e.confidence)}</span>
                  </button>
                </li>
              ))}
            </ul>
          </div>
        ) : null}
        {inEdges.length > 0 ? (
          <div>
            <p className="micro-label mb-1">Incoming</p>
            <ul className="space-y-1">
              {inEdges.map((e) => (
                <li key={e.id}>
                  <button
                    type="button"
                    onClick={() => cb.onSelectNode(e.source)}
                    className="flex w-full items-center justify-between gap-2 border border-[#242424] bg-[#141414] px-2 py-1.5 text-left text-xs hover:border-[#1E9BF0]"
                  >
                    <span className="min-w-0 truncate text-[#EDEDE8]">
                      {labelOf(e.source)} <span className="text-[#9A978E]">—{e.type}→</span>
                    </span>
                    <span className="tnum shrink-0 text-[#9A978E]">{fmtConf(e.confidence)}</span>
                  </button>
                </li>
              ))}
            </ul>
          </div>
        ) : null}
        {detailRels.length > 0 && outEdges.length + inEdges.length === 0
          ? detailRels.map((r: any, i: number) => {
              const rid = String(r.id ?? r.entity_id ?? r.target_id ?? r.target ?? "");
              const rlabel = String(r.label ?? r.name ?? rid);
              if (!rid) return null;
              return (
                <button
                  key={i}
                  type="button"
                  onClick={() => cb.onSelectNode(rid)}
                  className="mb-1 flex w-full items-center justify-between gap-2 border border-[#242424] bg-[#141414] px-2 py-1.5 text-left text-xs hover:border-[#1E9BF0]"
                >
                  <span className="min-w-0 truncate text-[#EDEDE8]">
                    {r.type ? <span className="text-[#9A978E]">{r.type} →</span> : null} {rlabel}
                  </span>
                  {r.confidence !== undefined ? <span className="tnum shrink-0 text-[#9A978E]">{fmtConf(r.confidence)}</span> : null}
                </button>
              );
            })
          : null}
      </Section>

      <Section title={`Evidence (${evidenceForNode.length})`}>
        {evidenceForNode.length === 0 ? (
          <p className="text-xs text-[#9A978E]">
            No loaded evidence references this entity. Evidence linked through graph relationships
            appears here; open the Evidence Vault for the full list.
          </p>
        ) : (
          <ul className="space-y-1.5">
            {evidenceForNode.slice(0, 12).map((ev, i) => (
              <li key={evId(ev) || i}>
                <button
                  type="button"
                  onClick={() => cb.onOpenEvidence(evId(ev) || null)}
                  className="flex w-full items-start gap-2 border border-[#242424] bg-[#141414] px-2 py-1.5 text-left hover:border-[#1E9BF0]"
                >
                  <FileText size={14} aria-hidden className="mt-0.5 shrink-0 text-[#C9B458]" />
                  <span className="min-w-0">
                    <span className="block truncate text-xs text-[#EDEDE8]">{evSource(ev)}</span>
                    <span className="tnum block text-[10px] text-[#9A978E]">
                      {fmtDate(evTimeRaw(ev))} · hash {shortHash(ev.hash ?? ev.content_hash ?? evId(ev))}
                    </span>
                  </span>
                </button>
              </li>
            ))}
          </ul>
        )}
      </Section>

      <Section title="Actions">
        <div className="space-y-2">
          <div className="flex gap-2">
            <button
              type="button"
              onClick={() => {
                cb.onExpandNode(node.id);
                cb.onCenterNode(node.id);
              }}
              disabled={!inCurrentGraph}
              className={`${btnSmall} flex-1`}
              title={inCurrentGraph ? "Highlight direct connections in the graph" : "This entity is not in the current graph slice"}
            >
              <Crosshair size={13} aria-hidden /> Expand connections
            </button>
            <button
              type="button"
              onClick={() => cb.onOpenEvidence(evidenceForNode[0] ? evId(evidenceForNode[0]) || null : null)}
              className={`${btnSmall} flex-1`}
            >
              View evidence
            </button>
          </div>
          {transforms.length ? (
            <div className="space-y-2">
              <p className="micro-label">Transforms</p>
              {transforms.map((t) => (
                <CollectOnTarget
                  key={t.label}
                  target={t.target}
                  workspaceId={workspaceId}
                  investigationId={investigationId}
                  onCollected={onCollected}
                  sources={t.sources}
                  label={t.label}
                />
              ))}
            </div>
          ) : null}
          <CollectOnTarget
            target={transformTarget}
            workspaceId={workspaceId}
            investigationId={investigationId}
            onCollected={onCollected}
          />
          {canWatch ? (
            <WatchOnTarget target={transformTarget} workspaceId={workspaceId} onCollected={onCollected} />
          ) : null}
          <MergeIntoEntity node={node} workspaceId={workspaceId} onCollected={onCollected} onClose={cb.onClose} />
          <p className="text-[10px] leading-relaxed text-[#6E6B63]">
            “Expand connections” highlights first-degree neighbours already in the loaded graph and
            loads this entity’s full detail. Start collection runs this entity as a transform:
            the target is routed by shape (domain/IP/handle/phone/crypto) to the matching engines.
          </p>
        </div>
      </Section>
    </PanelShell>
  );
}

/* ============================== edge panel ============================== */

export function EdgePanel({
  edge,
  nodesById,
  evidenceById,
  onCollected,
  workspaceId,
  investigationId,
  cb,
}: {
  edge: GraphEdge;
  nodesById: Map<string, GraphNode>;
  evidenceById: Map<string, EvidenceItem>;
  onCollected: (msg: string) => void;
  workspaceId: string | null;
  investigationId: string | null;
  cb: PanelCallbacks;
}) {
  const [showRaw, setShowRaw] = useState(false);
  const source = nodesById.get(edge.source);
  const target = nodesById.get(edge.target);
  const c = edge.confidence;
  const explanation =
    c === null || c === undefined
      ? "The API did not report a confidence value for this relationship."
      : `Reported confidence ${fmtConf(c)} (${confLabel(c)}). ${
          confLabel(c) === "low" || confLabel(c) === "very low"
            ? "Dashed edges in the graph mark relationships below 50%."
            : "Solid edges mark relationships at or above 50%."
        } ${edge.evidence_ids.length ? `Backed by ${edge.evidence_ids.length} evidence item${edge.evidence_ids.length === 1 ? "" : "s"}.` : "No evidence items are linked to this relationship in the loaded graph."}`;

  const metaRows: Array<[string, any]> = Object.entries(edge.meta || {}).filter(
    ([k]) => k !== "confidence"
  );

  return (
    <PanelShell eyebrow="Selection · Relationship" onClose={cb.onClose}>
      <div className="border-b border-[#222222] px-3 py-3">
        <p className="text-sm text-[#EDEDE8]">
          <button type="button" onClick={() => cb.onSelectNode(edge.source)} className="font-medium text-white underline-offset-2 hover:underline">
            {source?.label ?? edge.source}
          </button>
          <span className="text-[#9A978E]"> —{edge.type}→ </span>
          <button type="button" onClick={() => cb.onSelectNode(edge.target)} className="font-medium text-white underline-offset-2 hover:underline">
            {target?.label ?? edge.target}
          </button>
        </p>
        <p className="tnum mt-1 break-all text-[10px] text-[#6E6B63]">{edge.id}</p>
      </div>

      <Section title="Confidence">
        <div className="flex items-end gap-3">
          <span className="tnum text-3xl font-semibold leading-none text-white">{fmtConf(c)}</span>
          <span className="pb-0.5 text-xs capitalize text-[#9A978E]">{c === null || c === undefined ? "not reported" : confLabel(c)}</span>
        </div>
        <p className="mt-2 text-xs leading-relaxed text-[#B8B5AC]">{explanation}</p>
      </Section>

      <Section title="Endpoints">
        <AttrTable
          rows={[
            ["source", source ? `${source.label} (${source.type})` : edge.source],
            ["relationship", edge.type],
            ["target", target ? `${target.label} (${target.type})` : edge.target],
          ]}
        />
      </Section>

      <Section title={`Evidence (${edge.evidence_ids.length})`}>
        {edge.evidence_ids.length === 0 ? (
          <p className="text-xs text-[#9A978E]">No evidence ids attached to this relationship.</p>
        ) : (
          <ul className="space-y-1.5">
            {edge.evidence_ids.map((id) => {
              const ev = evidenceById.get(id);
              return (
                <li key={id}>
                  <button
                    type="button"
                    onClick={() => cb.onOpenEvidence(id)}
                    className="flex w-full items-start gap-2 border border-[#242424] bg-[#141414] px-2 py-1.5 text-left hover:border-[#1E9BF0]"
                  >
                    <FileText size={14} aria-hidden className="mt-0.5 shrink-0 text-[#C9B458]" />
                    <span className="min-w-0">
                      <span className="tnum block truncate text-[11px] text-[#EDEDE8]">{shortHash(id, 18)}</span>
                      <span className="block text-[10px] text-[#9A978E]">
                        {ev ? `${evSource(ev)} · ${fmtDate(evTimeRaw(ev))}` : "open in Evidence Vault"}
                      </span>
                    </span>
                  </button>
                </li>
              );
            })}
          </ul>
        )}
      </Section>

      {metaRows.length ? (
        <Section title="Attributes">
          <AttrTable rows={metaRows} />
        </Section>
      ) : null}

      <Section title="Inspect">
        <button type="button" onClick={() => setShowRaw((v) => !v)} aria-expanded={showRaw} className={btnSmall}>
          {showRaw ? "Hide raw relationship data" : "Show raw relationship data"}
        </button>
        {showRaw ? (
          <pre className="mt-2 max-h-56 overflow-auto border border-[#242424] bg-[#0D0D0D] p-2 text-[10px] leading-relaxed text-[#B8B5AC]">
            {JSON.stringify(edge, null, 2)}
          </pre>
        ) : null}
        <div className="mt-3">
          <CollectOnTarget
            target={target?.label ?? edge.target}
            workspaceId={workspaceId}
            investigationId={investigationId}
            onCollected={onCollected}
          />
          <p className="mt-1 text-[10px] text-[#6E6B63]">
            Collects the target end of this relationship into the active investigation.
          </p>
        </div>
      </Section>
    </PanelShell>
  );
}
