"use client";

import { useMemo, useState } from "react";
import { ChevronDown, ChevronRight } from "lucide-react";
import type { EvidenceItem, GraphNode } from "@/lib/api";
import {
  conf01,
  evEntityIds,
  evExcerpt,
  evId,
  evSource,
  evTime,
  fmtDate,
  fmtDateShort,
  nodeTime,
  toDate,
  trunc,
  typeColor,
} from "@/lib/utils";

export interface TimelineEvent {
  /** unique key */
  key: string;
  time: Date;
  label: string;
  kind: "entity" | "evidence";
  entityId: string | null;
  evidenceId: string | null;
  color: string;
  sub?: string;
}

export function buildTimelineEvents(
  nodes: GraphNode[],
  evidence: EvidenceItem[]
): TimelineEvent[] {
  const out: TimelineEvent[] = [];
  const byId = new Map(nodes.map((n) => [n.id, n]));
  for (const n of nodes) {
    const t = nodeTime(n);
    if (!t) continue;
    out.push({
      key: `n:${n.id}:${t.getTime()}`,
      time: t,
      label: n.label,
      kind: "entity",
      entityId: n.id,
      evidenceId: null,
      color: typeColor(n.type),
      sub: n.type,
    });
  }
  for (const ev of evidence) {
    const t = evTime(ev);
    if (!t) continue;
    const ids = evEntityIds(ev);
    const first = ids.length ? byId.get(ids[0]) : undefined;
    out.push({
      key: `e:${evId(ev) || evSource(ev)}:${t.getTime()}`,
      time: t,
      label: first ? `${first.label} — ${evSource(ev)}` : trunc(evExcerpt(ev) || evSource(ev), 48),
      kind: "evidence",
      entityId: ids[0] ?? null,
      evidenceId: evId(ev) || null,
      color: "#C9B458",
      sub: evSource(ev),
    });
  }
  out.sort((a, b) => a.time.getTime() - b.time.getTime());
  return out;
}

type Ordering = "last" | "newest" | "oldest";

export default function TimelinePanel({
  nodes,
  evidence,
  selectedNodeId,
  onSelectNode,
  onEvidenceClick,
  cutoff,
  onCutoffChange,
}: {
  nodes: GraphNode[];
  evidence: EvidenceItem[];
  selectedNodeId: string | null;
  onSelectNode: (id: string) => void;
  onEvidenceClick: (id: string) => void;
  cutoff: Date | null;
  onCutoffChange: (d: Date | null) => void;
}) {
  const [open, setOpen] = useState(true);
  const [ordering, setOrdering] = useState<Ordering>("last");

  const events = useMemo(() => buildTimelineEvents(nodes, evidence), [nodes, evidence]);

  const { min, max } = useMemo(() => {
    if (!events.length) return { min: 0, max: 1 };
    const lo = events[0].time.getTime();
    const hi = events[events.length - 1].time.getTime();
    const pad = Math.max(60_000, (hi - lo) * 0.05);
    return { min: lo - pad, max: hi + pad };
  }, [events]);

  const rows = useMemo(() => {
    // group events by entity (fall back to evidence key)
    const groups = new Map<string, { label: string; color: string; entityId: string | null; events: TimelineEvent[] }>();
    for (const e of events) {
      const gk = e.entityId ? `entity:${e.entityId}` : `ev:${e.key}`;
      const g = groups.get(gk) || {
        label: e.label,
        color: e.color,
        entityId: e.entityId,
        events: [],
      };
      g.events.push(e);
      groups.set(gk, g);
    }
    const list = [...groups.values()];
    const sortVal = (g: (typeof list)[number]) => {
      if (ordering === "oldest") return Math.min(...g.events.map((e) => e.time.getTime()));
      if (ordering === "newest") return -Math.max(...g.events.map((e) => e.time.getTime()));
      // "last": most recent activity first
      return -Math.max(...g.events.map((e) => e.time.getTime()));
    };
    list.sort((a, b) => sortVal(a) - sortVal(b));
    return list;
  }, [events, ordering]);

  const pct = (t: Date) => {
    const span = max - min || 1;
    return Math.max(0, Math.min(100, ((t.getTime() - min) / span) * 100));
  };

  const scrubValue = useMemo(() => {
    if (!cutoff) return 1000;
    const span = max - min || 1;
    return Math.round(Math.max(0, Math.min(1000, ((cutoff.getTime() - min) / span) * 1000)));
  }, [cutoff, min, max]);

  const handleScrub = (v: number) => {
    if (v >= 1000) {
      onCutoffChange(null);
      return;
    }
    const span = max - min || 1;
    onCutoffChange(new Date(min + (v / 1000) * span));
  };

  const playheadPct = cutoff ? pct(cutoff) : 100;

  return (
    <section aria-label="Timeline" className="border-t border-[#262626] bg-[#101010]">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2 px-3 py-2">
        <button
          type="button"
          onClick={() => setOpen((o) => !o)}
          aria-expanded={open}
          className="inline-flex items-center gap-1.5 text-xs font-medium text-[#EDEDE8] hover:text-white"
        >
          {open ? <ChevronDown size={14} aria-hidden /> : <ChevronRight size={14} aria-hidden />}
          Timeline
          <span className="tnum text-[11px] text-[#9A978E]">
            {events.length} event{events.length === 1 ? "" : "s"}
          </span>
        </button>

        {open && events.length > 0 ? (
          <>
            <label className="inline-flex items-center gap-2 text-[11px] text-[#9A978E]">
              Ordering
              <select
                aria-label="Timeline ordering"
                value={ordering}
                onChange={(e) => setOrdering(e.target.value as Ordering)}
                className="h-7 border border-[#2A2A2A] bg-[#141414] px-1.5 text-xs text-[#EDEDE8]"
              >
                <option value="last">Last event</option>
                <option value="newest">Newest first</option>
                <option value="oldest">Oldest first</option>
              </select>
            </label>

            <label className="flex min-w-[220px] flex-1 items-center gap-2 text-[11px] text-[#9A978E]">
              <span className="shrink-0">Show up to</span>
              <input
                type="range"
                min={0}
                max={1000}
                step={1}
                value={scrubValue}
                onChange={(e) => handleScrub(Number(e.target.value))}
                aria-label="Scrub playhead — filters the graph to events at or before this time"
                className="w-full"
              />
              <span className="tnum shrink-0 text-[#EDEDE8]">
                {cutoff ? fmtDateShort(cutoff) : "All time"}
              </span>
              {cutoff ? (
                <button
                  type="button"
                  onClick={() => onCutoffChange(null)}
                  className="shrink-0 border border-[#2A2A2A] px-2 py-0.5 text-[11px] text-[#EDEDE8] hover:bg-[#1A1A1A]"
                >
                  Clear
                </button>
              ) : null}
            </label>
          </>
        ) : null}
      </div>

      {open ? (
        events.length === 0 ? (
          <p className="px-4 pb-3 text-xs text-[#9A978E]">
            No dated events yet. Timeline points come from entity first-seen times and evidence
            collection times — run a collection to populate this.
          </p>
        ) : (
          <div className="px-3 pb-3">
            {/* axis ticks */}
            <div className="relative mb-1 ml-[172px] flex justify-between text-[10px] text-[#6E6B63]">
              <span className="tnum">{fmtDateShort(new Date(min))}</span>
              <span className="tnum">{fmtDateShort(new Date((min + max) / 2))}</span>
              <span className="tnum">{fmtDateShort(new Date(max))}</span>
            </div>
            <div className="max-h-[132px] space-y-0.5 overflow-y-auto pr-1">
              {rows.map((g) => {
                const isSel = g.entityId && g.entityId === selectedNodeId;
                return (
                  <div key={g.label + (g.entityId ?? "")} className="flex items-center gap-2">
                    <span
                      className={`w-[164px] shrink-0 truncate text-[11px] ${
                        isSel ? "text-white" : "text-[#B8B5AC]"
                      }`}
                      title={g.label}
                    >
                      {trunc(g.label, 26)}
                    </span>
                    <div className="relative h-6 flex-1 border-b border-[#222222]">
                      {/* playhead */}
                      <div
                        aria-hidden
                        className="absolute top-0 bottom-0 w-px bg-[#1E9BF0]/70"
                        style={{ left: `${playheadPct}%` }}
                      />
                      {g.events.map((e) => {
                        const dimmed = cutoff ? e.time.getTime() > cutoff.getTime() : false;
                        const sel = e.entityId === selectedNodeId && !!e.entityId;
                        return (
                          <button
                            key={e.key}
                            type="button"
                            title={`${e.label} — ${fmtDate(e.time)}`}
                            aria-label={`${e.label} at ${fmtDate(e.time)}${e.kind === "evidence" ? " (evidence)" : ""}`}
                            onClick={() => {
                              if (e.entityId) onSelectNode(e.entityId);
                              else if (e.evidenceId) onEvidenceClick(e.evidenceId);
                            }}
                            className="absolute top-1/2 -translate-x-1/2 -translate-y-1/2 rounded-full focus:outline-none"
                            style={{ left: `${pct(e.time)}%` }}
                          >
                            <span
                              className={`block rounded-full border ${
                                sel
                                  ? "border-white"
                                  : "border-[#0A0A0A]"
                              } ${e.kind === "evidence" ? "h-2 w-2" : "h-2.5 w-2.5"}`}
                              style={{
                                background: e.color,
                                opacity: dimmed ? 0.22 : 1,
                                boxShadow: sel ? "0 0 0 2px #0A0A0A, 0 0 0 3.5px #fff" : "none",
                              }}
                            />
                          </button>
                        );
                      })}
                    </div>
                    <span className="tnum w-[92px] shrink-0 text-right text-[10px] text-[#6E6B63]">
                      {fmtDateShort(
                        g.events[g.events.length - 1].time
                      )}
                    </span>
                  </div>
                );
              })}
            </div>
            <p className="mt-1.5 text-[10px] text-[#6E6B63]">
              Dots: entity first-seen (type colour) and evidence collections (olive). Scrubbing
              hides graph nodes dated after the playhead.
            </p>
          </div>
        )
      ) : null}
    </section>
  );
}

/** Ordered list of events (used by Reports preview too). */
export function timelineRows(nodes: GraphNode[], evidence: EvidenceItem[], limit = 30) {
  const events = buildTimelineEvents(nodes, evidence);
  const ordered = [...events].sort((a, b) => b.time.getTime() - a.time.getTime());
  return ordered.slice(0, limit);
}

export { conf01, toDate };
