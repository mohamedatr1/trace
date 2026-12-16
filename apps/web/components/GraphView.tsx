"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { forceCenter, forceCollide, forceLink, forceManyBody, forceSimulation } from "d3-force";
import {
  Crosshair,
  Download,
  Filter,
  Maximize2,
  Minus,
  Plus,
  RefreshCw,
  RotateCcw,
  Route,
  Search,
  Waypoints,
  X,
} from "lucide-react";
import type { EvidenceItem, GraphEdge, GraphNode } from "@/lib/api";
import { conf01, downloadFile, escapeHtml, fmtConf, nodeTime, trunc, typeColor } from "@/lib/utils";
import { btnSmall, Chip, EmptyState, ErrorBanner, Spinner } from "./ui";
import TimelinePanel from "./TimelinePanel";

/* ============================== layouts ============================== */

type Pt = { x: number; y: number };
type LayoutMode = "standard" | "hierarchical" | "grouping" | "geospatial";

/* ---------- geospatial (world map) ---------- */

export function nodeGeoDerived(node: GraphNode): boolean {
  const m: any = (node as any).meta || {};
  return String(m.geo_source || "").startsWith("derived");
}

export function nodeGeo(node: GraphNode): { lat: number; lon: number } | null {
  const m: any = (node as any).meta || {};
  const g = m.geo && typeof m.geo === "object" ? m.geo : m;
  const lat = Number(g?.lat);
  const lon = Number(g?.lon);
  if (Number.isFinite(lat) && Number.isFinite(lon) && lat >= -90 && lat <= 90 && lon >= -180 && lon <= 180) {
    return { lat, lon };
  }
  return null;
}

const MAP_W = 1600;
const MAP_H = 800;

function proj(lon: number, lat: number): Pt {
  return { x: ((lon + 180) / 360) * MAP_W - MAP_W / 2, y: ((90 - lat) / 180) * MAP_H - MAP_H / 2 };
}

/* Simplified continent outlines ([lon, lat] points, equirectangular). */
const WORLD_LAND: [number, number][][] = [
  [[-168, 66], [-150, 70], [-130, 70], [-115, 68], [-100, 69], [-88, 66], [-82, 62], [-79, 58], [-70, 55], [-65, 50], [-60, 46], [-68, 44], [-72, 42], [-74, 39], [-76, 35], [-80, 32], [-81, 26], [-84, 30], [-89, 30], [-94, 29], [-97, 26], [-97, 22], [-94, 18], [-90, 21], [-87, 21], [-83, 15], [-79, 9], [-81, 13], [-85, 16], [-89, 14], [-93, 15], [-96, 16], [-102, 18], [-106, 21], [-110, 24], [-114, 30], [-117, 33], [-122, 37], [-124, 43], [-124, 47], [-130, 54], [-142, 60], [-155, 59], [-162, 61], [-168, 66]],
  [[-79, 9], [-72, 11], [-64, 10], [-55, 6], [-50, 0], [-44, -3], [-35, -8], [-39, -13], [-41, -22], [-48, -27], [-53, -33], [-58, -39], [-62, -41], [-65, -45], [-67, -50], [-69, -54], [-71, -54], [-73, -46], [-73, -37], [-71, -30], [-70, -20], [-70, -18], [-75, -15], [-79, -8], [-81, -4], [-80, 1], [-77, 4], [-79, 9]],
  [[-17, 15], [-16, 21], [-10, 29], [-6, 35], [0, 36], [10, 37], [11, 34], [20, 32], [30, 31], [33, 28], [35, 24], [37, 20], [39, 16], [41, 13], [43, 12], [48, 11], [51, 12], [51, 10], [48, 5], [44, -1], [41, -7], [40, -13], [37, -19], [35, -23], [32, -27], [27, -33], [20, -35], [18, -33], [16, -28], [14, -22], [12, -16], [13, -10], [10, -2], [9, 4], [4, 6], [-3, 5], [-8, 5], [-13, 8], [-16, 12], [-17, 15]],
  [[-45, 60], [-42, 63], [-35, 67], [-25, 70], [-20, 75], [-28, 80], [-42, 80], [-55, 77], [-58, 71], [-54, 65], [-48, 61], [-45, 60]],
  [[-9, 37], [-9, 43], [-4, 44], [-2, 49], [0, 50], [3, 52], [6, 53], [8, 55], [8, 57], [12, 56], [17, 56], [20, 55], [22, 58], [25, 59], [29, 60], [27, 64], [22, 68], [17, 69], [13, 66], [9, 63], [5, 61], [5, 58], [1, 52], [-3, 49], [-5, 48], [-2, 44], [-9, 44], [-9, 39], [-9, 37]],
  [[29, 60], [38, 64], [50, 68], [66, 70], [82, 73], [98, 76], [112, 74], [128, 72], [144, 72], [158, 70], [172, 66], [178, 65], [170, 62], [162, 59], [158, 53], [152, 48], [145, 44], [141, 40], [139, 36], [134, 34], [129, 33], [123, 31], [121, 27], [116, 23], [110, 20], [108, 15], [106, 9], [104, 3], [101, 2], [99, 7], [97, 11], [94, 16], [92, 20], [89, 22], [87, 21], [84, 19], [80, 15], [77, 8], [75, 12], [72, 20], [70, 22], [66, 25], [61, 25], [57, 27], [52, 28], [50, 29], [48, 30], [53, 26], [58, 23], [55, 18], [48, 14], [44, 12], [43, 13], [39, 16], [37, 22], [35, 28], [36, 33], [34, 36], [30, 36], [27, 37], [28, 41], [33, 42], [39, 43], [46, 42], [49, 44], [47, 47], [42, 50], [36, 54], [31, 57], [29, 60]],
  [[100, 6], [103, 1], [105, 3], [108, 6], [110, 3], [108, 0], [104, 1], [100, 6]],
  [[112, -2], [118, -1], [124, -2], [130, -2], [136, -2], [141, -3], [147, -6], [141, -8], [134, -4], [126, -3], [118, -3], [112, -2]],
  [[130, 31], [133, 34], [136, 34], [139, 35], [140, 37], [141, 40], [141, 44], [143, 44], [141, 42], [140, 38], [137, 35], [133, 33], [130, 32], [130, 31]],
  [[-5, 50], [-3, 53], [-4, 55], [-5, 58], [-2, 58], [0, 55], [1, 52], [-1, 50], [-5, 50]],
  [[44, -16], [47, -14], [50, -15], [49, -19], [47, -23], [45, -25], [44, -21], [44, -16]],
  [[113, -22], [114, -27], [115, -33], [118, -35], [124, -33], [129, -32], [134, -33], [136, -35], [139, -37], [141, -38], [145, -38], [149, -37], [152, -33], [153, -28], [151, -23], [147, -19], [144, -14], [142, -11], [141, -16], [137, -12], [133, -11], [128, -13], [123, -16], [118, -20], [114, -21], [113, -22]],
];

function landPath(pts: [number, number][]): string {
  return (
    pts
      .map(([lon, lat], i) => {
        const p = proj(lon, lat);
        return `${i === 0 ? "M" : "L"}${p.x.toFixed(1)} ${p.y.toFixed(1)}`;
      })
      .join(" ") + " Z"
  );
}

function seeded(id: string): number {
  let h = 2166136261;
  for (let i = 0; i < id.length; i++) {
    h ^= id.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return ((h >>> 0) % 10000) / 10000;
}

function typeRank(type: string): number {
  const t = (type || "").toLowerCase();
  if (t.includes("org") || t.includes("company") || t.includes("domain")) return 0;
  if (t.includes("person") || t.includes("individual")) return 1;
  if (t.includes("ip") || t.includes("host") || t.includes("server") || t.includes("cert") || t.includes("url"))
    return 2;
  if (t.includes("vulnerab")) return 3;
  if (t.includes("event") || t.includes("document") || t.includes("doc") || t.includes("evidence")) return 4;
  return 2;
}

export function computeLayout(
  nodes: GraphNode[],
  edges: GraphEdge[],
  mode: LayoutMode
): Map<string, Pt> {
  const pos = new Map<string, Pt>();
  const n = nodes.length;
  if (n === 0) return pos;

  if (mode === "geospatial") {
    /* True equirectangular placement from observed coordinates (meta.geo).
       Nodes without coordinates are NOT fake-placed on the map: they sit in
       an "unlocated" row below it and are listed separately in the UI. */
    let unlocated = 0;
    const coordCounts = new Map<string, number>();
    for (const node of nodes) {
      const g = nodeGeo(node);
      if (g) {
        const p = proj(g.lon, g.lat);
        /* De-cluster nodes sharing city-level coordinates (e.g. several
           IPs geolocating across one metro area) on a deterministic ring
           wide enough to separate labels at fit-to-world zoom. */
        const key = `${g.lat.toFixed(0)},${g.lon.toFixed(0)}`;
        const idx = coordCounts.get(key) ?? 0;
        coordCounts.set(key, idx + 1);
        let ox = (seeded(node.id) - 0.5) * 24;
        let oy = (seeded(node.id + ":y") - 0.5) * 24;
        if (idx > 0) {
          const ang = idx * 2.39996; /* golden-angle scatter */
          const rad = 26 + Math.floor(idx / 6) * 20;
          ox = Math.cos(ang) * rad;
          oy = Math.sin(ang) * rad;
        }
        pos.set(node.id, { x: p.x + ox, y: p.y + oy });
      } else {
        pos.set(node.id, {
          x: -720 + (unlocated % 12) * 64,
          y: 472 + Math.floor(unlocated / 12) * 56,
        });
        unlocated++;
      }
    }
    return pos;
  }

  if (mode === "hierarchical") {
    const ranks = new Map<number, GraphNode[]>();
    for (const node of nodes) {
      const r = typeRank(node.type);
      if (!ranks.has(r)) ranks.set(r, []);
      ranks.get(r)!.push(node);
    }
    const keys = [...ranks.keys()].sort((a, b) => a - b);
    const degree = new Map<string, number>();
    for (const e of edges) {
      degree.set(e.source, (degree.get(e.source) ?? 0) + 1);
      degree.set(e.target, (degree.get(e.target) ?? 0) + 1);
    }
    keys.forEach((r, ri) => {
      const row = [...ranks.get(r)!].sort(
        (a, b) => (degree.get(b.id) ?? 0) - (degree.get(a.id) ?? 0)
      );
      const spacing = 150;
      const width = (row.length - 1) * spacing;
      row.forEach((node, i) => {
        pos.set(node.id, {
          x: i * spacing - width / 2 + (seeded(node.id) - 0.5) * 24,
          y: ri * 160 - ((keys.length - 1) * 160) / 2,
        });
      });
    });
    return pos;
  }

  if (mode === "grouping") {
    const groups = new Map<string, GraphNode[]>();
    for (const node of nodes) {
      const k = node.type || "entity";
      if (!groups.has(k)) groups.set(k, []);
      groups.get(k)!.push(node);
    }
    const keys = [...groups.keys()].sort();
    const cols = Math.max(1, Math.ceil(Math.sqrt(keys.length)));
    const cell = 340;
    keys.forEach((key, gi) => {
      const cx = (gi % cols) * cell - ((cols - 1) * cell) / 2;
      const cy = Math.floor(gi / cols) * cell - ((Math.ceil(keys.length / cols) - 1) * cell) / 2;
      const members = groups.get(key)!;
      members.forEach((node, i) => {
        if (members.length === 1) {
          pos.set(node.id, { x: cx, y: cy });
          return;
        }
        const ring = Math.ceil(i / 8);
        const idxInRing = i - (ring > 0 ? (ring - 1) * 8 + 1 : 0);
        const perRing = ring === 0 ? 1 : 8;
        const angle = (idxInRing / perRing) * Math.PI * 2 + ring * 0.5;
        const radius = ring * 78;
        pos.set(node.id, {
          x: cx + (ring === 0 ? 0 : Math.cos(angle) * radius),
          y: cy + (ring === 0 ? 0 : Math.sin(angle) * radius),
        });
      });
    });
    return pos;
  }

  /* Standard: professional force-directed layout (d3-force).
     Seeded initial circle for determinism, link distances scaled by endpoint
     types, charge repulsion, collision resolution so nodes never overlap.
     Disconnected components are shelf-packed into rows afterwards (no
     rank forces — they stacked leaves into a right-edge wall).
     Fixed 300 ticks (synchronous) so the layout is identical on every load. */
  {
    const R = Math.min(420, 90 + n * 3.2);
    type SimNode = { id: string; x: number; y: number; vx: number; vy: number; rank: number };
    const simNodes: SimNode[] = nodes.map((node, i) => {
      const a = (i / Math.max(1, n)) * Math.PI * 2 + seeded(node.id) * 0.6;
      const r = R * (0.35 + seeded(node.id + ":r") * 0.65);
      return {
        id: node.id,
        x: Math.cos(a) * r,
        y: Math.sin(a) * r * 0.78,
        vx: 0,
        vy: 0,
        rank: typeRank(node.type),
      };
    });
    const byId = new Map(simNodes.map((sn) => [sn.id, sn]));
    const links = edges
      .filter((e) => byId.has(e.source) && byId.has(e.target))
      .map((e) => ({ source: e.source, target: e.target, type: e.type }));
    const degreeMap = new Map<string, number>();
    for (const e of links) {
      degreeMap.set(e.source, (degreeMap.get(e.source) ?? 0) + 1);
      degreeMap.set(e.target, (degreeMap.get(e.target) ?? 0) + 1);
    }
    const degreeOf = (id: string) => degreeMap.get(id);
    const sim = forceSimulation<SimNode>(simNodes)
      .force(
        "link",
        forceLink<SimNode, { source: string; target: string; type: string }>(links)
          .id((d) => d.id)
          .distance((l) => {
            const s = byId.get(l.source as unknown as string);
            const tg = byId.get(l.target as unknown as string);
            const leaf = (r: number) => r >= 4;
            return s && tg && (leaf(s.rank) || leaf(tg.rank)) ? 190 : 130;
          })
          .strength(0.55)
      )
      .force("charge", forceManyBody<SimNode>().strength(-320).distanceMax(520))
      .force("center", forceCenter<SimNode>(0, 0).strength(0.12))
      .force("collide", forceCollide<SimNode>().radius((d) => 15 + Math.min(10, (degreeOf(d.id) ?? 1))).strength(0.9).iterations(3))
      .stop();
    for (let i = 0; i < 300; i++) sim.tick();
    /* Separate disconnected components horizontally so unrelated clusters
       never interleave (professional intelligence-graph presentation). */
    {
      const compAdj = new Map<string, string[]>();
      for (const sn of simNodes) compAdj.set(sn.id, []);
      for (const l of links) {
        compAdj.get(l.source as unknown as string)?.push(l.target as unknown as string);
        compAdj.get(l.target as unknown as string)?.push(l.source as unknown as string);
      }
      const seen = new Set<string>();
      const components: SimNode[][] = [];
      for (const sn of simNodes) {
        if (seen.has(sn.id)) continue;
        const stack = [sn];
        const comp: SimNode[] = [];
        seen.add(sn.id);
        while (stack.length) {
          const cur = stack.pop()!;
          comp.push(cur);
          for (const nb of compAdj.get(cur.id) ?? []) {
            if (!seen.has(nb)) {
              seen.add(nb);
              const nsn = byId.get(nb);
              if (nsn) stack.push(nsn);
            }
          }
        }
        components.push(comp);
      }
      if (components.length > 1) {
        /* Shelf-pack components into rows (largest first) so the whole
           graph stays inside one screen-width band: a single horizontal
           cursor line made the fit-zoom collapse (51%) and stacked labels
           into an illegible right-edge wall. */
        components.sort((a, b) => b.length - a.length);
        const ROW_W = 1500;
        let cursorX = 0;
        let cursorY = 0;
        let rowH = 0;
        for (const comp of components) {
          const minX0 = Math.min(...comp.map((c) => c.x));
          const maxX0 = Math.max(...comp.map((c) => c.x));
          const minY0 = Math.min(...comp.map((c) => c.y));
          const maxY0 = Math.max(...comp.map((c) => c.y));
          const w = maxX0 - minX0;
          const h = maxY0 - minY0;
          if (cursorX > 0 && cursorX + w > ROW_W) {
            cursorX = 0;
            cursorY += rowH + 160;
            rowH = 0;
          }
          const dx = cursorX - minX0;
          const dy = cursorY - minY0;
          for (const c of comp) {
            c.x += dx;
            c.y += dy;
          }
          cursorX += w + 140;
          rowH = Math.max(rowH, h);
        }
        const allMinX = Math.min(...simNodes.map((c) => c.x));
        const allMaxX = Math.max(...simNodes.map((c) => c.x));
        const allMinY = Math.min(...simNodes.map((c) => c.y));
        const allMaxY = Math.max(...simNodes.map((c) => c.y));
        const ccx = (allMinX + allMaxX) / 2;
        const ccy = (allMinY + allMaxY) / 2;
        for (const c of simNodes) {
          c.x -= ccx;
          c.y -= ccy;
        }
      }
    }
    for (const sn of simNodes) {
      pos.set(sn.id, {
        x: Math.max(-1400, Math.min(1400, sn.x || 0)),
        y: Math.max(-1100, Math.min(1100, sn.y || 0)),
      });
    }
    return pos;
  }
}

/* ============================== node glyphs ============================== */

function glyphFor(type: string) {
  const t = (type || "").toLowerCase();
  if (t.includes("vulnerab") || t.includes("cve") || t.includes("threat"))
    return (
      <>
        <path d="M12 3l7 2.8v5.4c0 4.8-2.9 8-7 9.8-4.1-1.8-7-5-7-9.8V5.8z" />
        <path d="M9 11.5l2 2 4-4.5" />
      </>
    );
  if (t.includes("certificat"))
    return (
      <>
        <circle cx="12" cy="9" r="5" />
        <path d="M9.2 13.2L7.5 21l4.5-2.6L16.5 21l-1.7-7.8" />
      </>
    );
  if (t.includes("event") || t.includes("calendar"))
    return (
      <>
        <path d="M4 6h16v14H4z" />
        <path d="M4 10.2h16M8 3.5V6.5M16 3.5V6.5" />
        <path d="M8 14h.01M12 14h.01M16 14h.01M8 17h.01M12 17h.01" />
      </>
    );
  if (t.includes("evidence"))
    return (
      <>
        <path d="M7 3h7l4 4v14H7z" />
        <path d="M14 3v4h4" />
        <path d="M9 14.8l2 2 4-4.3" />
      </>
    );
  if (t.includes("document") || t.includes("doc") || t.includes("file"))
    return (
      <>
        <path d="M7 3h7l4 4v14H7z" />
        <path d="M14 3v4h4M9.5 12h5M9.5 15.5h5" />
      </>
    );
  if (t.includes("person") || t.includes("individual") || t.includes("user"))
    return (
      <>
        <circle cx="12" cy="8" r="3.4" />
        <path d="M5.5 20c1.2-3.8 3.6-5.4 6.5-5.4s5.3 1.6 6.5 5.4" />
      </>
    );
  if (t.includes("url") || t.includes("website") || t.includes("web"))
    return (
      <>
        <circle cx="12" cy="12" r="8.5" />
        <path d="M3.5 12h17" />
        <path d="M12 3.5c2.8 2.5 2.8 14.5 0 17M12 3.5c-2.8 2.5-2.8 14.5 0 17" />
      </>
    );
  if (t.includes("ip") || t.includes("host") || t.includes("server") || t.includes("address"))
    return (
      <>
        <path d="M4 4.5h16V10H4z" />
        <path d="M4 14h16v5.5H4z" />
        <path d="M7 7.2h.01M7 16.7h.01" />
      </>
    );
  if (t.includes("org") || t.includes("company") || t.includes("domain") || t.includes("business"))
    return (
      <>
        <path d="M5 21V4h8l6 4v13" />
        <path d="M3.5 21h17M9 21v-4h4v4" />
        <path d="M8 7.5h2.5M8 11h2.5M13.5 12.5H16" />
      </>
    );
  return (
    <>
      <circle cx="11" cy="11" r="6.5" />
      <path d="M15.8 15.8L20.5 20.5" />
    </>
  );
}

/* ============================== communities ============================== */

export const COMMUNITY_COLORS = [
  "#E56B6F",
  "#E8A15C",
  "#D8C77E",
  "#96C9AE",
  "#7FC4F5",
  "#9B8CE8",
  "#E87FC0",
  "#8A94A6",
];

/**
 * Deterministic label-propagation clustering over the current nodes/edges.
 * Every node starts with its own label (its index in node order); each of
 * ~15 synchronous rounds every node adopts the most frequent neighbour
 * label (ties broken by the smallest label, so the result is identical on
 * every load). Isolated nodes keep their own label. Labels are then
 * remapped to dense community ids 0..N-1 in ascending label order.
 */
export function computeCommunities(
  nodes: GraphNode[],
  edges: GraphEdge[]
): Map<string, number> {
  const result = new Map<string, number>();
  if (!nodes.length) return result;
  const ids = nodes.map((n) => n.id);
  const idSet = new Set(ids);
  const adj = new Map<string, string[]>();
  for (const id of ids) adj.set(id, []);
  for (const e of edges) {
    if (!idSet.has(e.source) || !idSet.has(e.target) || e.source === e.target) continue;
    adj.get(e.source)?.push(e.target);
    adj.get(e.target)?.push(e.source);
  }
  let labels = ids.map((_, i) => i);
  const indexOf = new Map(ids.map((id, i) => [id, i]));
  for (let iter = 0; iter < 15; iter++) {
    const next = labels.slice();
    let changed = false;
    for (let i = 0; i < ids.length; i++) {
      const neighbours = adj.get(ids[i]) ?? [];
      if (!neighbours.length) continue;
      const counts = new Map<number, number>();
      for (const nb of neighbours) {
        const lab = labels[indexOf.get(nb) ?? -1];
        if (lab === undefined) continue;
        counts.set(lab, (counts.get(lab) ?? 0) + 1);
      }
      let best = labels[i];
      let bestCount = -1;
      for (const lab of [...counts.keys()].sort((a, b) => a - b)) {
        const c = counts.get(lab) ?? 0;
        if (c > bestCount) {
          bestCount = c;
          best = lab;
        }
      }
      next[i] = best;
      if (best !== labels[i]) changed = true;
    }
    labels = next;
    if (!changed) break;
  }
  const remap = new Map<number, number>();
  for (const lab of [...new Set(labels)].sort((a, b) => a - b)) {
    remap.set(lab, remap.size);
  }
  ids.forEach((id, i) => result.set(id, remap.get(labels[i]) ?? 0));
  return result;
}

/* ============================== component ============================== */

export interface GraphViewProps {
  nodes: GraphNode[];
  edges: GraphEdge[];
  truncated: boolean;
  loading: boolean;
  error: string;
  selectedNodeId: string | null;
  selectedEdgeId: string | null;
  onSelectNode: (id: string | null) => void;
  onSelectEdge: (id: string | null) => void;
  expandedId: string | null;
  onExpandNode: (id: string | null) => void;
  focusRequest: { id: string; nonce: number } | null;
  evidence: EvidenceItem[];
  cutoff: Date | null;
  onCutoffChange: (d: Date | null) => void;
  onEvidenceClick: (id: string) => void;
  onRefresh: () => void;
  onRetry: () => void;
  onGoCollect: () => void;
  /** True while any API request (collect/search/copilot/graph) is in flight. */
  requestsInFlight?: boolean;
  /** Toggle server-side leaf aggregation (document/URL leaves folded into hubs). */
  onIncludeLeavesChange?: (include: boolean) => void;
}

export default function GraphView(props: GraphViewProps) {
  const {
    nodes,
    edges,
    truncated,
    loading,
    error,
    selectedNodeId,
    selectedEdgeId,
    onSelectNode,
    onSelectEdge,
    expandedId,
    onExpandNode,
    focusRequest,
    evidence,
    cutoff,
    onCutoffChange,
    onEvidenceClick,
    onRefresh,
    onRetry,
    onGoCollect,
    requestsInFlight,
    onIncludeLeavesChange,
  } = props;

  const [layoutMode, setLayoutMode] = useState<LayoutMode>("standard");
  const [resetNonce, setResetNonce] = useState(0);
  const [positions, setPositions] = useState<Map<string, Pt>>(new Map());
  const [pan, setPan] = useState<Pt>({ x: 420, y: 260 });
  const [zoom, setZoom] = useState(1);
  const [size, setSize] = useState({ w: 900, h: 520 });
  const containerRef = useRef<HTMLDivElement>(null);
  const minimapRef = useRef<HTMLCanvasElement>(null);
  const minimapExtentRef = useRef<{ minX: number; minY: number; scale: number } | null>(null);


  const dragRef = useRef<{
    kind: "node" | "pan";
    nodeId?: string;
    startX: number;
    startY: number;
    origX: number;
    origY: number;
    moved: boolean;
    pointerId: number;
  } | null>(null);

  const [searchOpen, setSearchOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState("");
  const [searchIdx, setSearchIdx] = useState(0);
  const searchInputRef = useRef<HTMLInputElement>(null);
  const [geoPanelOpen, setGeoPanelOpen] = useState(true);
  const [legendOpen, setLegendOpen] = useState(true);

  const [pathOpen, setPathOpen] = useState(false);
  const [pathA, setPathA] = useState("");
  const [pathB, setPathB] = useState("");
  const [pathResult, setPathResult] = useState<string[] | null>(null);
  const [pathError, setPathError] = useState("");

  const [filtersOpen, setFiltersOpen] = useState(false);
  const [includeLeaves, setIncludeLeaves] = useState(false);
  const [typeFilter, setTypeFilter] = useState<Set<string> | null>(null);
  const [focusText, setFocusText] = useState("");
  const [focusRadius, setFocusRadius] = useState(0); // 0 = all
  const [minDegree, setMinDegree] = useState(0);
  const [hideIsolated, setHideIsolated] = useState(false);
  const [hideDocs, setHideDocs] = useState(false);
  const [minConf, setMinConf] = useState(0);
  const [relType, setRelType] = useState("");

  const [highlightIntermediaries, setHighlightIntermediaries] = useState(false);
  const [highlightRels, setHighlightRels] = useState(false);
  const [showCommunities, setShowCommunities] = useState(false);
  const [exportOpen, setExportOpen] = useState(false);
  const [hint, setHint] = useState("");
  const [activitiesSignal, setActivitiesSignal] = useState(0);

  /* ---------- layout (recomputed when graph or mode changes) ---------- */
  const nodesKey = useMemo(() => nodes.map((n) => n.id).join(","), [nodes]);
  const edgesKey = useMemo(() => edges.map((e) => e.id).join(","), [edges]);
  const needsFitRef = useRef(true);
  useEffect(() => {
    needsFitRef.current = true;
    setPositions(computeLayout(nodes, edges, layoutMode));
    setPathResult(null);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [nodesKey, edgesKey, layoutMode, resetNonce]);

  /* Fit only right after a fresh layout — never while dragging a node. */
  useEffect(() => {
    if (!needsFitRef.current || positions.size === 0) return;
    needsFitRef.current = false;
    if (layoutMode === "geospatial") {
      const geoList = nodes.filter((n) => nodeGeo(n));
      fitView(positions, geoList.length ? geoList : nodes);
    } else {
      fitView(positions, nodes);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [positions]);

  /* responsive size */
  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    const ro = new ResizeObserver(() => {
      const r = el.getBoundingClientRect();
      setSize({ w: Math.max(300, r.width), h: Math.max(260, r.height) });
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const fitView = useCallback(
    (posMap: Map<string, Pt>, nodeList: GraphNode[]) => {
      if (layoutMode === "geospatial") {
        /* Fit the whole world map into view (reference-photo framing);
           users can zoom into clusters from there. */
        const z = Math.max(0.08, Math.min(size.w / (MAP_W + 80), size.h / (MAP_H + 80)));
        setZoom(z);
        /* Shift right so the geospatial info panel (top-left) does not cover
           the Americas on typical analyst screens. */
        setPan({ x: size.w / 2 + Math.min(110, size.w * 0.07), y: size.h / 2 });
        return;
      }
      const pts = nodeList.map((n) => posMap.get(n.id)).filter(Boolean) as Pt[];
      if (!pts.length) {
        setPan({ x: size.w / 2, y: size.h / 2 });
        setZoom(1);
        return;
      }
      const minX = Math.min(...pts.map((p) => p.x)) - 70;
      const maxX = Math.max(...pts.map((p) => p.x)) + 70;
      const minY = Math.min(...pts.map((p) => p.y)) - 60;
      const maxY = Math.max(...pts.map((p) => p.y)) + 60;
      const bw = Math.max(1, maxX - minX);
      const bh = Math.max(1, maxY - minY);
      const z = Math.max(0.12, Math.min(1.4, size.w / bw, size.h / bh));
      setZoom(z);
      setPan({
        x: size.w / 2 - ((minX + maxX) / 2) * z,
        y: size.h / 2 - ((minY + maxY) / 2) * z,
      });
    },
    [size.w, size.h, layoutMode]
  );

  const centerOn = useCallback(
    (id: string, keepZoomAtLeast = 0.85) => {
      const p = positions.get(id);
      if (!p) return;
      const z = Math.max(zoom, keepZoomAtLeast);
      setZoom(z);
      setPan({ x: size.w / 2 - p.x * z, y: size.h / 2 - p.y * z });
    },
    [positions, size, zoom]
  );

  useEffect(() => {
    if (focusRequest) centerOn(focusRequest.id);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [focusRequest?.nonce]);

  /* ---------- filtering ---------- */
  const allTypes = useMemo(
    () => [...new Set(nodes.map((n) => n.type || "entity"))].sort(),
    [nodes]
  );
  const allRelTypes = useMemo(
    () => [...new Set(edges.map((e) => e.type || "related_to"))].sort(),
    [edges]
  );

  const allDegree = useMemo(() => {
    const d = new Map<string, number>();
    for (const e of edges) {
      d.set(e.source, (d.get(e.source) ?? 0) + 1);
      d.set(e.target, (d.get(e.target) ?? 0) + 1);
    }
    return d;
  }, [edges]);

  const focusId = useMemo(() => {
    const q = focusText.trim().toLowerCase();
    if (!q) return null;
    return (
      nodes.find((n) => n.label.toLowerCase() === q)?.id ??
      nodes.find((n) => n.label.toLowerCase().includes(q))?.id ??
      null
    );
  }, [focusText, nodes]);

  const focusDistances = useMemo(() => {
    if (!focusId || focusRadius <= 0) return null;
    const adj = new Map<string, string[]>();
    for (const e of edges) {
      adj.set(e.source, [...(adj.get(e.source) ?? []), e.target]);
      adj.set(e.target, [...(adj.get(e.target) ?? []), e.source]);
    }
    const dist = new Map<string, number>([[focusId, 0]]);
    const queue = [focusId];
    while (queue.length) {
      const cur = queue.shift()!;
      const d = dist.get(cur) ?? 0;
      if (d >= focusRadius) continue;
      for (const nb of adj.get(cur) ?? []) {
        if (!dist.has(nb)) {
          dist.set(nb, d + 1);
          queue.push(nb);
        }
      }
    }
    return dist;
  }, [focusId, focusRadius, edges]);

  const visibleNodes = useMemo(() => {
    return nodes.filter((n) => {
      if (typeFilter && !typeFilter.has(n.type || "entity")) return false;
      const c = conf01(n.confidence);
      if (minConf > 0 && c !== null && c < minConf) return false;
      if (cutoff) {
        const t = nodeTime(n);
        if (t && t.getTime() > cutoff.getTime()) return false;
      }
      if (hideDocs && (n.type === "url" || n.type === "document") && n.id !== focusId) return false;
      if (minDegree > 0 && (allDegree.get(n.id) ?? 0) < minDegree && n.id !== focusId) return false;
      if (hideIsolated && (allDegree.get(n.id) ?? 0) === 0 && n.id !== focusId) return false;
      if (focusDistances && !focusDistances.has(n.id)) return false;
      return true;
    });
  }, [nodes, typeFilter, minConf, cutoff, hideDocs, minDegree, hideIsolated, focusDistances, allDegree, focusId]);

  const visibleIds = useMemo(() => new Set(visibleNodes.map((n) => n.id)), [visibleNodes]);

  const visibleEdges = useMemo(
    () =>
      edges.filter(
        (e) =>
          visibleIds.has(e.source) &&
          visibleIds.has(e.target) &&
          (!relType || e.type === relType)
      ),
    [edges, visibleIds, relType]
  );

  const degree = useMemo(() => {
    const d = new Map<string, number>();
    for (const e of visibleEdges) {
      d.set(e.source, (d.get(e.source) ?? 0) + 1);
      d.set(e.target, (d.get(e.target) ?? 0) + 1);
    }
    return d;
  }, [visibleEdges]);

  /* Communities: deterministic label propagation over the visible graph. */
  const communityOf = useMemo(
    () => computeCommunities(visibleNodes, visibleEdges),
    [visibleNodes, visibleEdges]
  );
  const communityCount = useMemo(() => new Set(communityOf.values()).size, [communityOf]);
  const nodeFill = useCallback(
    (n: GraphNode) =>
      showCommunities
        ? COMMUNITY_COLORS[(communityOf.get(n.id) ?? 0) % COMMUNITY_COLORS.length]
        : typeColor(n.type),
    [showCommunities, communityOf]
  );

  /* Minimap: full-extent node dots + current viewport rectangle. */
  useEffect(() => {
    const canvas = minimapRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    const W = canvas.width;
    const H = canvas.height;
    ctx.clearRect(0, 0, W, H);
    const pts = visibleNodes
      .map((n) => positions.get(n.id))
      .filter(Boolean) as Pt[];
    if (!pts.length) return;
    const minX = Math.min(...pts.map((p) => p.x)) - 40;
    const maxX = Math.max(...pts.map((p) => p.x)) + 40;
    const minY = Math.min(...pts.map((p) => p.y)) - 40;
    const maxY = Math.max(...pts.map((p) => p.y)) + 40;
    const scale = Math.min(W / Math.max(1, maxX - minX), H / Math.max(1, maxY - minY));
    minimapExtentRef.current = { minX, minY, scale };
    const toPx = (p: Pt) => ({
      x: (p.x - minX) * scale,
      y: (p.y - minY) * scale,
    });
    for (const n of visibleNodes) {
      const p = positions.get(n.id);
      if (!p) continue;
      const px = toPx(p);
      ctx.fillStyle = nodeFill(n);
      ctx.beginPath();
      ctx.arc(px.x, px.y, n.id === selectedNodeId ? 3 : 2, 0, Math.PI * 2);
      ctx.fill();
    }
    const vx = (-pan.x / zoom - minX) * scale;
    const vy = (-pan.y / zoom - minY) * scale;
    ctx.strokeStyle = "#1E9BF0";
    ctx.lineWidth = 1.2;
    ctx.strokeRect(vx, vy, (size.w / zoom) * scale, (size.h / zoom) * scale);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [positions, visibleNodes, pan, zoom, size, selectedNodeId, layoutMode, nodeFill]);

  const neighborSet = useMemo(() => {
    if (!expandedId) return new Set<string>();
    const s = new Set<string>([expandedId]);
    for (const e of visibleEdges) {
      if (e.source === expandedId) s.add(e.target);
      if (e.target === expandedId) s.add(e.source);
    }
    return s;
  }, [expandedId, visibleEdges]);

  /* in-graph search */
  const searchMatches = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return [] as GraphNode[];
    return visibleNodes.filter(
      (n) =>
        n.label.toLowerCase().includes(q) ||
        n.id.toLowerCase().includes(q) ||
        (n.type || "").toLowerCase().includes(q)
    );
  }, [visibleNodes, searchQuery]);

  useEffect(() => setSearchIdx(0), [searchQuery]);

  const pathEdgeSet = useMemo(() => {
    if (!pathResult || pathResult.length < 2) return new Set<string>();
    const s = new Set<string>();
    for (const e of visibleEdges) {
      for (let i = 0; i < pathResult.length - 1; i++) {
        if (
          (e.source === pathResult[i] && e.target === pathResult[i + 1]) ||
          (e.target === pathResult[i] && e.source === pathResult[i + 1])
        )
          s.add(e.id);
      }
    }
    return s;
  }, [pathResult, visibleEdges]);

  const findPath = useCallback(
    (a: string, b: string) => {
      setPathError("");
      if (!a || !b) {
        setPathError("Pick both a start and an end node.");
        setPathResult(null);
        return;
      }
      if (a === b) {
        setPathResult([a]);
        return;
      }
      const adj = new Map<string, string[]>();
      for (const e of visibleEdges) {
        if (!adj.has(e.source)) adj.set(e.source, []);
        if (!adj.has(e.target)) adj.set(e.target, []);
        adj.get(e.source)!.push(e.target);
        adj.get(e.target)!.push(e.source);
      }
      const prev = new Map<string, string | null>([[a, null]]);
      const queue = [a];
      while (queue.length) {
        const cur = queue.shift()!;
        if (cur === b) break;
        for (const nb of adj.get(cur) ?? []) {
          if (!prev.has(nb)) {
            prev.set(nb, cur);
            queue.push(nb);
          }
        }
      }
      if (!prev.has(b)) {
        setPathError("No path connects those nodes in the currently filtered graph.");
        setPathResult(null);
        return;
      }
      const path: string[] = [];
      let cur: string | null = b;
      while (cur) {
        path.unshift(cur);
        cur = prev.get(cur) ?? null;
      }
      setPathResult(path);
      onSelectNode(path[0] ?? null);
    },
    [visibleEdges, onSelectNode]
  );

  /* ---------- pointer interaction ---------- */
  function handleNodeClick(id: string) {
    if (pathOpen) {
      if (!pathA) {
        setPathA(id);
        setHint(`Path start: ${nodes.find((n) => n.id === id)?.label ?? id} — now click the end node.`);
      } else if (!pathB && id !== pathA) {
        setPathB(id);
        findPath(pathA, id);
        setHint("");
      } else {
        setPathA(id);
        setPathB("");
        setPathResult(null);
        setHint(`Path start reset to ${nodes.find((n) => n.id === id)?.label ?? id}.`);
      }
      onSelectNode(id);
      return;
    }
    onSelectNode(id);
    onSelectEdge(null);
  }

  function onNodePointerDown(e: React.PointerEvent, id: string) {
    e.stopPropagation();
    try {
      (e.currentTarget as Element).setPointerCapture?.(e.pointerId);
    } catch {
      /* pointer capture is a nicety; container handlers still track the drag */
    }
    const p = positions.get(id) ?? { x: 0, y: 0 };
    dragRef.current = {
      kind: "node",
      nodeId: id,
      startX: e.clientX,
      startY: e.clientY,
      origX: p.x,
      origY: p.y,
      moved: false,
      pointerId: e.pointerId,
    };
  }

  function onBackgroundPointerDown(e: React.PointerEvent) {
    dragRef.current = {
      kind: "pan",
      startX: e.clientX,
      startY: e.clientY,
      origX: pan.x,
      origY: pan.y,
      moved: false,
      pointerId: e.pointerId,
    };
  }

  function onPointerMove(e: React.PointerEvent) {
    const d = dragRef.current;
    if (!d || d.pointerId !== e.pointerId) return;
    const dx = e.clientX - d.startX;
    const dy = e.clientY - d.startY;
    if (Math.abs(dx) + Math.abs(dy) > 3) d.moved = true;
    if (!d.moved) return;
    if (d.kind === "pan") {
      setPan({ x: d.origX + dx, y: d.origY + dy });
    } else if (d.nodeId) {
      const nx = d.origX + dx / zoom;
      const ny = d.origY + dy / zoom;
      setPositions((prev) => {
        const next = new Map(prev);
        next.set(d.nodeId!, { x: nx, y: ny });
        return next;
      });
    }
  }

  function onPointerUp(e: React.PointerEvent) {
    const d = dragRef.current;
    if (!d) return;
    dragRef.current = null;
    if (d.kind === "node" && d.nodeId && !d.moved) handleNodeClick(d.nodeId);
    if (d.kind === "pan" && !d.moved) {
      onSelectNode(null);
      onSelectEdge(null);
    }
  }

  function onWheel(e: React.WheelEvent) {
    const el = containerRef.current;
    if (!el) return;
    const r = el.getBoundingClientRect();
    const mx = e.clientX - r.left;
    const my = e.clientY - r.top;
    const factor = e.deltaY < 0 ? 1.12 : 0.89;
    const nz = Math.max(0.12, Math.min(3, zoom * factor));
    setZoom(nz);
    setPan({
      x: mx - (mx - pan.x) * (nz / zoom),
      y: my - (my - pan.y) * (nz / zoom),
    });
  }

  function zoomStep(dir: 1 | -1) {
    const nz = Math.max(0.12, Math.min(3, zoom * (dir === 1 ? 1.2 : 0.83)));
    setPan({
      x: size.w / 2 - (size.w / 2 - pan.x) * (nz / zoom),
      y: size.h / 2 - (size.h / 2 - pan.y) * (nz / zoom),
    });
    setZoom(nz);
  }

  function onKeyDown(e: React.KeyboardEvent) {
    if ((e.target as HTMLElement)?.tagName === "INPUT" || (e.target as HTMLElement)?.tagName === "SELECT") return;
    if (e.key === "+" || e.key === "=") {
      zoomStep(1);
      e.preventDefault();
    } else if (e.key === "-" || e.key === "_") {
      zoomStep(-1);
      e.preventDefault();
    } else if (e.key === "Escape") {
      onSelectNode(null);
      onSelectEdge(null);
      onExpandNode(null);
      setPathResult(null);
      setPathOpen(false);
    } else if (e.key.startsWith("Arrow")) {
      e.preventDefault();
      if (!visibleNodes.length) return;
      const cur = visibleNodes.find((n) => n.id === selectedNodeId);
      if (!cur) {
        onSelectNode(visibleNodes[0].id);
        centerOn(visibleNodes[0].id);
        return;
      }
      const cp = positions.get(cur.id) ?? { x: 0, y: 0 };
      let best: GraphNode | null = null;
      let bestScore = Infinity;
      for (const n of visibleNodes) {
        if (n.id === cur.id) continue;
        const p = positions.get(n.id);
        if (!p) continue;
        const dx = p.x - cp.x;
        const dy = p.y - cp.y;
        let score: number | null = null;
        if (e.key === "ArrowRight" && dx > 4) score = Math.abs(dy) * 2 + dx * 0.25;
        if (e.key === "ArrowLeft" && dx < -4) score = Math.abs(dy) * 2 - dx * 0.25;
        if (e.key === "ArrowDown" && dy > 4) score = Math.abs(dx) * 2 + dy * 0.25;
        if (e.key === "ArrowUp" && dy < -4) score = Math.abs(dx) * 2 - dy * 0.25;
        if (score !== null && score < bestScore) {
          bestScore = score;
          best = n;
        }
      }
      if (best) {
        onSelectNode(best.id);
        onSelectEdge(null);
      }
    }
  }

  function cycleSearch() {
    if (!searchMatches.length) return;
    const idx = searchIdx % searchMatches.length;
    const node = searchMatches[idx];
    setSearchIdx((searchIdx + 1) % searchMatches.length);
    onSelectNode(node.id);
    centerOn(node.id);
  }

  /* ---------- export (current filtered graph) ---------- */
  function exportGraph(format: "json" | "csv" | "html" | "graphml") {
    setExportOpen(false);
    const stamp = new Date().toISOString().slice(0, 10);
    if (format === "json") {
      downloadFile(
        `trace-graph-${stamp}.json`,
        JSON.stringify(
          {
            exported_at: new Date().toISOString(),
            truncated,
            nodes: visibleNodes,
            edges: visibleEdges,
          },
          null,
          2
        ),
        "application/json"
      );
    } else if (format === "csv") {
      const esc = (v: any) => `"${String(v ?? "").replace(/"/g, '""')}"`;
      const lines = [
        "source_id,source_label,source_type,target_id,target_label,target_type,relationship,confidence,evidence_ids",
        ...visibleEdges.map((e) => {
          const s = nodes.find((n) => n.id === e.source);
          const t = nodes.find((n) => n.id === e.target);
          return [
            e.source,
            s?.label ?? "",
            s?.type ?? "",
            e.target,
            t?.label ?? "",
            t?.type ?? "",
            e.type,
            e.confidence ?? "",
            e.evidence_ids.join(";"),
          ]
            .map(esc)
            .join(",");
        }),
      ];
      downloadFile(`trace-graph-edges-${stamp}.csv`, lines.join("\n"), "text/csv");
    } else if (format === "graphml") {
      const esc = (v: unknown) => escapeHtml(String(v ?? ""));
      const nodeXml = visibleNodes
        .map(
          (n) =>
            `  <node id="${esc(n.id)}">\n` +
            `    <data key="d_node_label">${esc(n.label)}</data>\n` +
            `    <data key="d_node_type">${esc(n.type)}</data>\n` +
            `  </node>`
        )
        .join("\n");
      const edgeXml = visibleEdges
        .map((e, i) => {
          const conf =
            typeof e.confidence === "number" && Number.isFinite(e.confidence)
              ? `\n    <data key="d_edge_confidence">${esc(e.confidence)}</data>`
              : "";
          return (
            `  <edge id="e${i}" source="${esc(e.source)}" target="${esc(e.target)}">\n` +
            `    <data key="d_edge_type">${esc(e.type)}</data>${conf}\n` +
            `  </edge>`
          );
        })
        .join("\n");
      const graphml = [
        `<?xml version="1.0" encoding="UTF-8"?>`,
        `<graphml xmlns="http://graphml.graphdrawing.org/xmlns" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:schemaLocation="http://graphml.graphdrawing.org/xmlns http://graphml.graphdrawing.org/xmlns/1.0/graphml.xsd">`,
        `  <key id="d_node_label" for="node" attr.name="label" attr.type="string"/>`,
        `  <key id="d_node_type" for="node" attr.name="type" attr.type="string"/>`,
        `  <key id="d_edge_type" for="edge" attr.name="type" attr.type="string"/>`,
        `  <key id="d_edge_confidence" for="edge" attr.name="confidence" attr.type="double"/>`,
        `  <graph id="trace" edgedefault="directed">`,
        nodeXml,
        edgeXml,
        `  </graph>`,
        `</graphml>`,
        ``,
      ].join("\n");
      downloadFile(`trace-graph-${stamp}.graphml`, graphml, "application/vnd.graphml+xml");
    } else {
      const nodeRows = visibleNodes
        .map(
          (n) =>
            `<tr><td>${escapeHtml(trunc(n.label, 60))}</td><td>${escapeHtml(n.type)}</td><td>${escapeHtml(fmtConf(n.confidence))}</td><td>${escapeHtml(String(n.verification ?? "—"))}</td></tr>`
        )
        .join("");
      const edgeRows = visibleEdges
        .map((e) => {
          const s = nodes.find((n) => n.id === e.source);
          const t = nodes.find((n) => n.id === e.target);
          return `<tr><td>${escapeHtml(s?.label ?? e.source)}</td><td>${escapeHtml(e.type)}</td><td>${escapeHtml(t?.label ?? e.target)}</td><td>${escapeHtml(fmtConf(e.confidence))}</td><td>${escapeHtml(e.evidence_ids.join(", ") || "—")}</td></tr>`;
        })
        .join("");
      const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>TRACE graph export ${stamp}</title><style>body{font-family:system-ui,sans-serif;background:#0A0A0A;color:#EDEDE8;margin:24px}h1{font-size:18px}h2{font-size:14px;color:#9A978E;text-transform:uppercase;letter-spacing:.1em}table{border-collapse:collapse;width:100%;margin-bottom:28px}th,td{border:1px solid #262626;padding:6px 8px;font-size:12px;text-align:left}th{background:#141414;color:#9A978E}</style></head><body><h1>TRACE graph export</h1><p>${visibleNodes.length} nodes · ${visibleEdges.length} edges · exported ${new Date().toISOString()}${truncated ? " · truncated by API" : ""}</p><h2>Nodes</h2><table><thead><tr><th>Label</th><th>Type</th><th>Confidence</th><th>Verification</th></tr></thead><tbody>${nodeRows || '<tr><td colspan="4">None</td></tr>'}</tbody></table><h2>Edges</h2><table><thead><tr><th>Source</th><th>Relationship</th><th>Target</th><th>Confidence</th><th>Evidence</th></tr></thead><tbody>${edgeRows || '<tr><td colspan="5">None</td></tr>'}</tbody></table></body></html>`;
      downloadFile(`trace-graph-${stamp}.html`, html, "text/html");
    }
  }

  const nodeById = useMemo(() => new Map(nodes.map((n) => [n.id, n])), [nodes]);
  const showLabels = visibleNodes.length <= 220;
  const [reducedMotion] = useState(
    () =>
      typeof window !== "undefined" &&
      typeof window.matchMedia === "function" &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches
  );
  const pulsesActive = Boolean(requestsInFlight || loading) && !reducedMotion;
  const geoNodes = useMemo(() => visibleNodes.filter((n) => nodeGeo(n)), [visibleNodes]);
  const unlocatedNodes = useMemo(
    () => visibleNodes.filter((n) => !nodeGeo(n)),
    [visibleNodes]
  );
  const intermediaries = useMemo(
    () => new Set([...degree.entries()].filter(([, d]) => d >= 2).map(([id]) => id)),
    [degree]
  );
  const selectedEdge = edges.find((e) => e.id === selectedEdgeId) ?? null;

  const layoutBtn = (mode: LayoutMode, label: string) => (
    <button
      key={mode}
      type="button"
      aria-pressed={layoutMode === mode}
      onClick={() => setLayoutMode(mode)}
      className={`${btnSmall} ${layoutMode === mode ? "border-[#1E9BF0] bg-[#0E1D29] text-[#7FC4F5]" : ""}`}
    >
      {label}
    </button>
  );

  return (
    <div className="flex min-h-0 flex-1 flex-col bg-[#0A0A0A]">
      {/* ---------- toolbar ---------- */}
      <div className="flex flex-wrap items-center gap-x-5 gap-y-2 border-b border-[#262626] bg-[#101010] px-3 py-2">
        <div className="flex items-center gap-2">
          <span className="micro-label">Graph View</span>
          <div className="flex gap-1" role="group" aria-label="Graph layout mode">
            {layoutBtn("standard", "Standard")}
            {layoutBtn("hierarchical", "Hierarchical")}
            {layoutBtn("grouping", "Grouping")}
            {layoutBtn("geospatial", "Geospatial")}
          </div>
        </div>

        <div className="flex items-center gap-2">
          <span className="micro-label">Highlight</span>
          <button
            type="button"
            aria-pressed={highlightIntermediaries}
            onClick={() => setHighlightIntermediaries((v) => !v)}
            className={btnSmall}
            title="Highlight connector nodes with two or more connections"
          >
            Intermediaries
          </button>
          <button
            type="button"
            aria-pressed={highlightRels}
            onClick={() => setHighlightRels((v) => !v)}
            className={btnSmall}
            title="Emphasise all relationships (edges)"
          >
            Relationships
          </button>
          <button
            type="button"
            onClick={() => {
              setActivitiesSignal((s) => s + 1);
              setHint("Timeline opened below — scrub the playhead to filter by time.");
            }}
            className={btnSmall}
            title="Open the activities timeline"
          >
            Activities
          </button>
          <button
            type="button"
            aria-pressed={showCommunities}
            onClick={() => setShowCommunities((v) => !v)}
            className={`${btnSmall} ${showCommunities ? "border-[#1E9BF0] bg-[#0E1D29] text-[#7FC4F5]" : ""}`}
            title="Colour nodes by label-propagation community instead of entity type"
          >
            Communities
          </button>
          {showCommunities ? <Chip tone="blue">{communityCount} communities</Chip> : null}
        </div>

        <div className="flex items-center gap-2">
          <span className="micro-label">Find</span>
          <button
            type="button"
            aria-pressed={searchOpen}
            onClick={() => {
              setSearchOpen((v) => !v);
              setTimeout(() => searchInputRef.current?.focus(), 30);
            }}
            className={btnSmall}
          >
            <Search size={13} aria-hidden /> Search
          </button>
          <button
            type="button"
            aria-pressed={pathOpen}
            onClick={() => {
              setPathOpen((v) => !v);
              if (!pathOpen && selectedNodeId && !pathA) setPathA(selectedNodeId);
            }}
            className={btnSmall}
          >
            <Route size={13} aria-hidden /> Find Path
          </button>
          <button
            type="button"
            onClick={() => {
              if (!selectedNodeId) {
                setHint("Select a node first, then use Find Linked to highlight its direct connections.");
                setSearchOpen(true);
                setTimeout(() => searchInputRef.current?.focus(), 30);
                return;
              }
              onExpandNode(expandedId === selectedNodeId ? null : selectedNodeId);
            }}
            className={btnSmall}
            title="Highlight everything directly linked to the selected node"
          >
            <Waypoints size={13} aria-hidden /> Find Linked
          </button>
        </div>

        <div className="flex items-center gap-2">
          <span className="micro-label">Configure</span>
          <button
            type="button"
            aria-pressed={filtersOpen}
            onClick={() => setFiltersOpen((v) => !v)}
            className={btnSmall}
          >
            <Filter size={13} aria-hidden /> Filters
            {(typeFilter ? 1 : 0) + (minConf > 0 ? 1 : 0) + (relType ? 1 : 0) > 0 ? (
              <span className="tnum rounded-full bg-[#1E9BF0] px-1 text-[10px] font-semibold text-white">
                {(typeFilter ? 1 : 0) + (minConf > 0 ? 1 : 0) + (relType ? 1 : 0)}
              </span>
            ) : null}
          </button>
        </div>

        <div className="relative flex items-center gap-2">
          <span className="micro-label">Share</span>
          <button
            type="button"
            aria-haspopup="menu"
            aria-expanded={exportOpen}
            onClick={() => setExportOpen((v) => !v)}
            className={btnSmall}
          >
            <Download size={13} aria-hidden /> Export
          </button>
          {exportOpen ? (
            <div
              role="menu"
              aria-label="Export graph"
              className="absolute right-0 top-full z-30 mt-1 w-56 border border-[#2E2E2E] bg-[#141414] py-1 shadow-xl"
            >
              <p className="px-3 py-1.5 text-[10px] text-[#9A978E]">
                Exports the currently filtered graph ({visibleNodes.length} nodes,{" "}
                {visibleEdges.length} edges).
              </p>
              {(
                [
                  ["json", "JSON — graph data"],
                  ["csv", "CSV — edges"],
                  ["html", "HTML — readable report"],
                  ["graphml", "GraphML — graph exchange"],
                ] as const
              ).map(([fmt, label]) => (
                <button
                  key={fmt}
                  type="button"
                  role="menuitem"
                  onClick={() => exportGraph(fmt)}
                  className="block w-full px-3 py-1.5 text-left text-xs text-[#EDEDE8] hover:bg-[#1E1E1E]"
                >
                  {label}
                </button>
              ))}
            </div>
          ) : null}
        </div>

        <div className="ml-auto flex items-center gap-2">
          <span className="tnum hidden text-[11px] text-[#9A978E] md:inline">
            {visibleNodes.length}/{nodes.length} nodes · {visibleEdges.length}/{edges.length} edges
          </span>
          {truncated ? <Chip tone="olive" title="The API truncated this graph">truncated</Chip> : null}
          <button type="button" onClick={onRefresh} className={btnSmall} aria-label="Refresh graph from API">
            <RefreshCw size={13} aria-hidden /> Refresh
          </button>
        </div>
      </div>

      {/* ---------- search row ---------- */}
      {searchOpen ? (
        <div className="flex flex-wrap items-center gap-2 border-b border-[#262626] bg-[#0E1013] px-3 py-2">
          <label htmlFor="graph-search" className="micro-label">
            In-graph search
          </label>
          <input
            id="graph-search"
            ref={searchInputRef}
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                e.preventDefault();
                cycleSearch();
              }
            }}
            placeholder="Node label, id or type…"
            className="h-8 w-64 border border-[#2A2A2A] bg-[#101010] px-2.5 text-sm text-[#EDEDE8] placeholder:text-[#5E5B54] focus:border-[#1E9BF0] focus:outline-none"
          />
          <button type="button" onClick={cycleSearch} disabled={!searchMatches.length} className={btnSmall}>
            Next match
          </button>
          <span className="tnum text-[11px] text-[#9A978E]" role="status">
            {searchQuery.trim()
              ? searchMatches.length
                ? `${(searchIdx % searchMatches.length) + 1} of ${searchMatches.length} matches highlighted`
                : "No node matches"
              : "Type to highlight matching nodes"}
          </span>
          <button
            type="button"
            onClick={() => {
              setSearchOpen(false);
              setSearchQuery("");
            }}
            className={btnSmall}
            aria-label="Close in-graph search"
          >
            <X size={13} aria-hidden />
          </button>
        </div>
      ) : null}

      {/* ---------- path row ---------- */}
      {pathOpen ? (
        <div className="flex flex-wrap items-center gap-2 border-b border-[#262626] bg-[#0E1013] px-3 py-2">
          <span className="micro-label">Find Path</span>
          <select
            aria-label="Path start node"
            value={pathA}
            onChange={(e) => setPathA(e.target.value)}
            className="h-8 max-w-[220px] border border-[#2A2A2A] bg-[#101010] px-2 text-xs text-[#EDEDE8]"
          >
            <option value="">Start node…</option>
            {visibleNodes.map((n) => (
              <option key={n.id} value={n.id}>
                {trunc(n.label, 36)}
              </option>
            ))}
          </select>
          <span aria-hidden className="text-[#9A978E]">→</span>
          <select
            aria-label="Path end node"
            value={pathB}
            onChange={(e) => setPathB(e.target.value)}
            className="h-8 max-w-[220px] border border-[#2A2A2A] bg-[#101010] px-2 text-xs text-[#EDEDE8]"
          >
            <option value="">End node…</option>
            {visibleNodes.map((n) => (
              <option key={n.id} value={n.id}>
                {trunc(n.label, 36)}
              </option>
            ))}
          </select>
          <button type="button" onClick={() => findPath(pathA, pathB)} className={btnSmall}>
            Find path
          </button>
          <button
            type="button"
            onClick={() => {
              setPathA("");
              setPathB("");
              setPathResult(null);
              setPathError("");
            }}
            className={btnSmall}
          >
            Clear path
          </button>
          <span className="text-[11px] text-[#9A978E]">
            …or click two nodes on the canvas in order.
          </span>
          {pathError ? <span role="alert" className="text-[11px] text-[#E5A49D]">{pathError}</span> : null}
          {pathResult ? (
            <span className="flex flex-wrap items-center gap-1 text-[11px] text-[#D8C77E]" role="status">
              Path ({pathResult.length - 1} hop{pathResult.length === 2 ? "" : "s"}):
              {pathResult.map((id, i) => (
                <span key={id + i} className="inline-flex items-center gap-1">
                  {i > 0 ? <span aria-hidden>→</span> : null}
                  <button
                    type="button"
                    onClick={() => {
                      onSelectNode(id);
                      centerOn(id);
                    }}
                    className="border border-[#4A4224] bg-[#1D1A0E] px-1.5 py-0.5 text-[#D8C77E] hover:bg-[#2A2412]"
                  >
                    {trunc(nodeById.get(id)?.label ?? id, 24)}
                  </button>
                </span>
              ))}
            </span>
          ) : null}
        </div>
      ) : null}

      {/* ---------- filters row ---------- */}
      {filtersOpen ? (
        <div className="flex flex-wrap items-start gap-x-6 gap-y-3 border-b border-[#262626] bg-[#0E1013] px-3 py-2.5">
          <div>
            <span className="micro-label mb-1.5 block">Entity types</span>
            <div className="flex max-w-[480px] flex-wrap gap-1">
              {allTypes.map((t) => {
                const active = !typeFilter || typeFilter.has(t);
                return (
                  <button
                    key={t}
                    type="button"
                    aria-pressed={active}
                    onClick={() => {
                      const cur = new Set(typeFilter ?? allTypes);
                      if (cur.has(t)) cur.delete(t);
                      else cur.add(t);
                      setTypeFilter(cur.size === allTypes.length ? null : cur);
                    }}
                    className={`inline-flex items-center gap-1.5 border px-2 py-0.5 text-[11px] ${
                      active
                        ? "border-[#3A3A3A] bg-[#1C1C1C] text-[#EDEDE8]"
                        : "border-[#262626] bg-transparent text-[#6E6B63] line-through"
                    }`}
                  >
                    <span className="inline-block h-2 w-2 rounded-full" style={{ background: typeColor(t) }} />
                    {t}
                  </button>
                );
              })}
              {allTypes.length === 0 ? <span className="text-[11px] text-[#9A978E]">No types in graph</span> : null}
            </div>
          </div>
          <label className="block text-[11px] text-[#9A978E]">
            <span className="micro-label mb-1.5 block">Minimum confidence</span>
            <span className="flex items-center gap-2">
              <input
                type="range"
                min={0}
                max={100}
                value={Math.round(minConf * 100)}
                onChange={(e) => setMinConf(Number(e.target.value) / 100)}
                aria-label="Minimum confidence"
                className="w-36"
              />
              <span className="tnum text-[#EDEDE8]">{Math.round(minConf * 100)}%</span>
            </span>
            <span className="mt-0.5 block text-[10px] text-[#6E6B63]">Nodes without reported confidence stay visible.</span>
          </label>
          <label className="block text-[11px] text-[#9A978E]">
            <span className="micro-label mb-1.5 block">Relationship type</span>
            <select
              value={relType}
              onChange={(e) => setRelType(e.target.value)}
              aria-label="Relationship type filter"
              className="h-8 border border-[#2A2A2A] bg-[#101010] px-2 text-xs text-[#EDEDE8]"
            >
              <option value="">All relationships</option>
              {allRelTypes.map((t) => (
                <option key={t} value={t}>
                  {t}
                </option>
              ))}
            </select>
          </label>
          <div className="mt-1">
            <span className="micro-label mb-1.5 block">Focus entity (show only its neighborhood)</span>
            <input
              value={focusText}
              onChange={(e) => setFocusText(e.target.value)}
              list="graph-focus-options"
              placeholder="Type a node label, e.g. example.com"
              aria-label="Focus entity"
              className="h-8 w-56 border border-[#2A2A2A] bg-[#101010] px-2 text-xs text-[#EDEDE8] placeholder:text-[#5E5B54] focus:border-[#1E9BF0] focus:outline-none"
            />
            <datalist id="graph-focus-options">
              {nodes.slice(0, 200).map((n) => (
                <option key={n.id} value={n.label} />
              ))}
            </datalist>
            {focusText.trim() && !focusId ? (
              <span className="mt-0.5 block text-[10px] text-[#D8C77E]">No node matches “{focusText}” — showing all.</span>
            ) : null}
            <label className="mt-2 block text-[11px] text-[#9A978E]">
              <span className="micro-label mb-1 block">Focus radius (hops)</span>
              <select
                value={focusRadius}
                onChange={(e) => setFocusRadius(Number(e.target.value))}
                aria-label="Focus radius in hops"
                className="h-8 border border-[#2A2A2A] bg-[#101010] px-2 text-xs text-[#EDEDE8]"
              >
                <option value={0}>All nodes</option>
                <option value={1}>1 hop (direct)</option>
                <option value={2}>2 hops</option>
                <option value={3}>3 hops</option>
              </select>
            </label>
          </div>
          <label className="mt-3 block text-[11px] text-[#9A978E]">
            <span className="micro-label mb-1.5 block">Minimum connections</span>
            <span className="flex items-center gap-2">
              <input
                type="range"
                min={0}
                max={5}
                value={minDegree}
                onChange={(e) => setMinDegree(Number(e.target.value))}
                aria-label="Minimum connections"
                className="w-36"
              />
              <span className="tnum text-[#EDEDE8]">{minDegree}</span>
            </span>
          </label>
          <div className="mt-3 space-y-1.5">
            <label className="flex cursor-pointer items-center gap-2 text-[11px] text-[#9A978E]">
              <input type="checkbox" checked={hideIsolated} onChange={(e) => setHideIsolated(e.target.checked)} aria-label="Hide isolated nodes" />
              Hide isolated nodes (no relationships)
            </label>
            <label className="flex cursor-pointer items-center gap-2 text-[11px] text-[#9A978E]">
              <input type="checkbox" checked={hideDocs} onChange={(e) => setHideDocs(e.target.checked)} aria-label="Hide documents and URLs" />
              Hide documents &amp; URLs (entities only)
            </label>
          </div>
          <button
            type="button"
            onClick={() => {
              setTypeFilter(null);
              setMinConf(0);
              setRelType("");
              setFocusText("");
              setFocusRadius(0);
              setMinDegree(0);
              setHideIsolated(false);
              setHideDocs(false);
            }}
            className={`${btnSmall} mt-4`}
          >
            Reset filters
          </button>
          <label className="mt-4 flex cursor-pointer items-center gap-2 text-[11px] text-[#9A978E]">
            <input
              type="checkbox"
              checked={includeLeaves}
              onChange={(e) => {
                setIncludeLeaves(e.target.checked);
                onIncludeLeavesChange?.(e.target.checked);
              }}
              aria-label="Include leaf documents and URLs"
            />
            Show leaf documents/URLs (aggregated into hubs by default)
          </label>
        </div>
      ) : null}

      {hint ? (
        <p role="status" className="border-b border-[#262626] bg-[#0E1D29] px-3 py-1.5 text-[11px] text-[#7FC4F5]">
          {hint}{" "}
          <button type="button" onClick={() => setHint("")} className="underline" aria-label="Dismiss hint">
            dismiss
          </button>
        </p>
      ) : null}

      {/* ---------- canvas ---------- */}
      <div
        ref={containerRef}
        tabIndex={0}
        role="application"
        aria-label="Entity graph canvas. Arrow keys move the selection, plus and minus zoom, Escape clears. Drag nodes to move them, drag background to pan, scroll to zoom, double-click a node to highlight its connections."
        className="relative min-h-[320px] flex-1 touch-none overflow-hidden bg-[#0A0A0A] focus:outline-none"
        onKeyDown={onKeyDown}
        onPointerMove={onPointerMove}
        onPointerUp={onPointerUp}
        onPointerLeave={onPointerUp}
        onWheel={onWheel}
      >
        {/* dot grid backdrop (screen-space, cheap) */}
        <div
          aria-hidden
          className="pointer-events-none absolute inset-0 opacity-60"
          style={{
            backgroundImage: "radial-gradient(circle, #1D1D1D 1px, transparent 1px)",
            backgroundSize: "26px 26px",
            backgroundPosition: `${pan.x}px ${pan.y}px`,
          }}
        />

        {error ? (
          <div className="absolute left-1/2 top-3 z-20 w-[min(560px,92%)] -translate-x-1/2">
            <ErrorBanner message={error} onRetry={onRetry} />
          </div>
        ) : null}

        {loading ? (
          <div className="absolute inset-0 z-10 flex items-center justify-center bg-[#0A0A0A]/60">
            <div className="border border-[#262626] bg-[#111111] px-5 py-3">
              <Spinner label="Loading graph from API…" />
            </div>
          </div>
        ) : null}

        {!loading && nodes.length === 0 ? (
          <div className="absolute inset-0 z-10 flex items-center justify-center p-4">
            <EmptyState
              title="No entities in this graph yet"
              hint={
                error
                  ? "The graph could not be loaded — see the error above."
                  : "Collect a target (for example example.com) to discover entities and relationships, then they will appear here."
              }
              action={
                <span className="flex gap-2">
                  <button type="button" onClick={onGoCollect} className="inline-flex h-9 items-center bg-[#1E9BF0] px-4 text-sm font-medium text-white hover:bg-[#2D9CDB]">
                    Collect a target
                  </button>
                  <button type="button" onClick={onRefresh} className={btnSmall}>
                    <RefreshCw size={13} aria-hidden /> Refresh
                  </button>
                </span>
              }
            />
          </div>
        ) : null}

        <svg
          className="absolute inset-0 h-full w-full"
          width={size.w}
          height={size.h}
          role="img"
          aria-label={`Graph with ${visibleNodes.length} visible nodes and ${visibleEdges.length} visible relationships`}
        >
          <defs>
            <marker id="trace-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M0 0L10 5L0 10z" fill="#5A5A5A" />
            </marker>
            <marker id="trace-arrow-sel" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M0 0L10 5L0 10z" fill="#1E9BF0" />
            </marker>
            <marker id="trace-arrow-path" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M0 0L10 5L0 10z" fill="#C9B458" />
            </marker>
          </defs>

          <rect
            x={0}
            y={0}
            width={size.w}
            height={size.h}
            fill="transparent"
            onPointerDown={onBackgroundPointerDown}
            style={{ cursor: "grab" }}
          >
            <title>Drag to pan. Click empty space to clear the selection.</title>
          </rect>

          <g transform={`translate(${pan.x},${pan.y}) scale(${zoom})`}>
            {layoutMode === "geospatial" ? (
              <g aria-hidden pointerEvents="none">
                <rect x={-MAP_W / 2} y={-MAP_H / 2} width={MAP_W} height={MAP_H}
                  fill="#0C0C0B" stroke="#2A2A27" strokeWidth={1 / zoom} />
                {[-150, -120, -90, -60, -30, 0, 30, 60, 90, 120, 150].map((lon) => {
                  const p = proj(lon, 0);
                  return (
                    <line key={`v${lon}`} x1={p.x} y1={-MAP_H / 2} x2={p.x} y2={MAP_H / 2}
                      stroke="#1B1B19" strokeWidth={1 / zoom} />
                  );
                })}
                {[-60, -30, 0, 30, 60].map((lat) => {
                  const p = proj(0, lat);
                  return (
                    <line key={`h${lat}`} x1={-MAP_W / 2} y1={p.y} x2={MAP_W / 2} y2={p.y}
                      stroke="#1B1B19" strokeWidth={1 / zoom} />
                  );
                })}
                {WORLD_LAND.map((pts, i) => (
                  <path key={i} d={landPath(pts)} fill="#242420" stroke="#3F3F39"
                    strokeWidth={1.2 / zoom} strokeLinejoin="round" />
                ))}
                <text x={0} y={-MAP_H / 2 + 26} textAnchor="middle" fontSize={13 / zoom}
                  fill="#6E6B63" letterSpacing="2">
                  WORLD — OBSERVED INFRASTRUCTURE (geo-enriched IP entities)
                </text>
              </g>
            ) : null}
            {/* edges */}
            {visibleEdges.map((e, ei) => {
              const s = positions.get(e.source);
              const t = positions.get(e.target);
              if (!s || !t) return null;
              const c = conf01(e.confidence);
              const lowConf = c !== null && c < 0.5;
              const isPath = pathEdgeSet.has(e.id);
              const isSel = e.id === selectedEdgeId;
              const dim =
                (expandedId !== null && !neighborSet.has(e.source) && e.source !== expandedId) ||
                (expandedId !== null && e.source !== expandedId && e.target !== expandedId);
              const stroke = isPath ? "#C9B458" : isSel ? "#1E9BF0" : highlightRels ? "#7FC4F5" : lowConf ? "#4A463C" : "#3D3D3D";
              const sNode = nodeById.get(e.source);
              const tNode = nodeById.get(e.target);
              const geoArc =
                layoutMode === "geospatial" &&
                !!sNode && !!tNode && !!nodeGeo(sNode) && !!nodeGeo(tNode);
              /* Geospatial canvas shows located entities only — unlocated
                 nodes stay in the side list (clicking one switches layout). */
              if (layoutMode === "geospatial" && !geoArc) return null;
              const mx = (s.x + t.x) / 2;
              const my = (s.y + t.y) / 2;
              const arcLen = Math.hypot(t.x - s.x, t.y - s.y);
              const edgeD = geoArc
                ? `M${s.x} ${s.y} Q${mx} ${my - arcLen * 0.22} ${t.x} ${t.y}`
                : `M${s.x} ${s.y} L${t.x} ${t.y}`;
              return (
                <g key={e.id} opacity={dim ? 0.16 : 1}>
                  <path
                    d={edgeD}
                    fill="none"
                    stroke="transparent"
                    strokeWidth={14 / zoom}
                    onPointerDown={(ev) => {
                      ev.stopPropagation();
                      onSelectEdge(e.id);
                      onSelectNode(null);
                    }}
                    style={{ cursor: "pointer" }}
                  >
                    <title>{`${nodeById.get(e.source)?.label ?? e.source} —${e.type}→ ${nodeById.get(e.target)?.label ?? e.target} (click to inspect)`}</title>
                  </path>
                  <path
                    d={edgeD}
                    fill="none"
                    stroke={geoArc && !lowConf ? "#5DADE2" : stroke}
                    strokeWidth={(geoArc ? 1.9 : isPath || isSel ? 2.4 : highlightRels ? 1.8 : 1.2) / Math.sqrt(zoom)}
                    strokeDasharray={lowConf && !isPath && !isSel ? `${6 / zoom} ${4 / zoom}` : undefined}
                    markerEnd={`url(#${isPath ? "trace-arrow-path" : isSel ? "trace-arrow-sel" : "trace-arrow"})`}
                    pointerEvents="none"
                  />
                  {pulsesActive && layoutMode === "geospatial" ? (
                    <circle r={3.4 / Math.sqrt(zoom)} fill="#1E9BF0" pointerEvents="none">
                      <animateMotion
                        dur="2.4s"
                        begin={`${(ei % 5) * 0.45}s`}
                        repeatCount="indefinite"
                        path={edgeD}
                      />
                    </circle>
                  ) : null}
                  {isSel ? (
                    <text
                      x={(s.x + t.x) / 2}
                      y={(s.y + t.y) / 2 - 6 / zoom}
                      textAnchor="middle"
                      fontSize={11 / zoom}
                      fill="#7FC4F5"
                      pointerEvents="none"
                    >
                      {e.type}
                    </text>
                  ) : null}
                </g>
              );
            })}

            {/* nodes */}
            {(layoutMode === "geospatial"
              ? visibleNodes.filter((n) => nodeGeo(n))
              : visibleNodes
            ).map((n) => {
              const p = positions.get(n.id);
              if (!p) return null;
              const isSel = n.id === selectedNodeId;
              const isSearch = searchMatches.some((m) => m.id === n.id);
              const isPath = pathResult?.includes(n.id) ?? false;
              const isInter = highlightIntermediaries && intermediaries.has(n.id);
              const dimOthers =
                (highlightIntermediaries && !isInter && !isSel) ||
                (expandedId !== null && !neighborSet.has(n.id));
              const r = 11 + Math.min(10, Math.sqrt(degree.get(n.id) ?? 1) * 1.7);
              const label =
                (showLabels || isSel || isSearch || isPath) &&
                !(layoutMode === "geospatial" && !nodeGeo(n) && !isSel) &&
                !(layoutMode === "geospatial" && zoom < 0.9 && !isSel && !isSearch && !isPath) &&
                !(visibleNodes.length > 36 && (degree.get(n.id) ?? 0) < 2 && !isSel && !isSearch && !isPath);
              return (
                <g
                  key={n.id}
                  transform={`translate(${p.x},${p.y})`}
                  opacity={dimOthers ? 0.3 : 1}
                  onPointerDown={(ev) => onNodePointerDown(ev, n.id)}
                  onDoubleClick={(ev) => {
                    ev.stopPropagation();
                    onSelectNode(n.id);
                    onExpandNode(n.id);
                    setHint(`Highlighting connections of ${n.label}. Use Find Linked again or click empty space to clear.`);
                  }}
                  style={{ cursor: "grab" }}
                  role="button"
                  aria-label={`${n.label}, ${n.type}${n.confidence !== null ? `, confidence ${fmtConf(n.confidence)}` : ""}`}
                >
                  <title>{`${n.label} (${n.type})${n.confidence !== null ? ` — ${fmtConf(n.confidence)} confidence` : ""}. Drag to move, double-click to highlight connections.`}</title>
                  {isSel ? <circle r={r + 5 / Math.sqrt(zoom)} fill="none" stroke="#FFFFFF" strokeWidth={1.8 / Math.sqrt(zoom)} /> : null}
                  {isSearch && !isSel ? (
                    <circle r={r + 4 / Math.sqrt(zoom)} fill="none" stroke="#1E9BF0" strokeWidth={1.6 / Math.sqrt(zoom)} strokeDasharray={`${4 / zoom} ${3 / zoom}`} />
                  ) : null}
                  {isInter && !isSel ? (
                    <circle r={r + 4 / Math.sqrt(zoom)} fill="none" stroke="#C9B458" strokeWidth={1.6 / Math.sqrt(zoom)} />
                  ) : null}
                  {layoutMode === "geospatial" && nodeGeoDerived(n) && !isSel ? (
                    <circle r={r + 3.5 / Math.sqrt(zoom)} fill="none" stroke="#8A867D" strokeWidth={1.2 / Math.sqrt(zoom)}
                      strokeDasharray={`${3 / zoom} ${2.4 / zoom}`} pointerEvents="none">
                      <title>Derived location — from this entity&apos;s resolved IPs</title>
                    </circle>
                  ) : null}
                  {isPath ? (
                    <circle r={r + 7 / Math.sqrt(zoom)} fill="none" stroke="#C9B458" strokeWidth={1.2 / Math.sqrt(zoom)} strokeDasharray={`${3 / zoom} ${3 / zoom}`} />
                  ) : null}
                  {pulsesActive && !!nodeGeo(n) ? (
                    <circle r={r + 3} fill="none" stroke="#1E9BF0" strokeWidth={1.4 / Math.sqrt(zoom)} pointerEvents="none">
                      <animate attributeName="r" values={`${r + 3};${r + 17}`} dur="1.6s" repeatCount="indefinite" />
                      <animate attributeName="opacity" values="0.85;0" dur="1.6s" repeatCount="indefinite" />
                    </circle>
                  ) : null}
                  <circle r={r} fill={nodeFill(n)} stroke="#0A0A0A" strokeWidth={1.4} />
                  <g transform="translate(-6.6,-6.6) scale(0.55)" pointerEvents="none">
                    <g fill="none" stroke="#101010" strokeWidth={2.1} strokeLinecap="round" strokeLinejoin="round">
                      {glyphFor(n.type)}
                    </g>
                  </g>
                  <circle r={r + 9} fill="transparent" pointerEvents="all" />
                  {label ? (
                    <text
                      y={r + 15 / Math.sqrt(zoom)}
                      textAnchor="middle"
                      fontSize={10.5 / Math.sqrt(zoom)}
                      fill={isSel ? "#FFFFFF" : "#CFCBC2"}
                      pointerEvents="none"
                      style={{ paintOrder: "stroke", stroke: "#0A0A0A", strokeWidth: 3.2 / Math.sqrt(zoom) }}
                    >
                      {trunc(n.label, 30)}
                    </text>
                  ) : null}
                </g>
              );
            })}
          </g>
        </svg>

        {layoutMode === "geospatial" ? (
          <div className="absolute left-3 top-3 z-20 w-60 border border-[#2E2E2E] bg-[#101010]/95 shadow-xl">
            <div className="flex items-center justify-between border-b border-[#262626] px-3 py-2">
              <p className="micro-label">
                Geospatial · {geoNodes.length} located · {unlocatedNodes.length} unlocated
              </p>
              <button
                type="button"
                onClick={() => setGeoPanelOpen((v) => !v)}
                aria-expanded={geoPanelOpen}
                className="shrink-0 text-[10px] text-[#9A978E] hover:text-white"
              >
                {geoPanelOpen ? "Hide" : "Show"}
              </button>
            </div>
            {geoPanelOpen ? (<>
            <p className="px-3 py-1.5 text-[10px] leading-snug text-[#6E6B63]">
              Coordinates come from IP geo enrichment (observed) or are derived from a
              domain&apos;s resolved IPs (dashed ring). Entities with neither are listed
              below — never guessed. Blue pulses = requests in flight.
            </p>
            {unlocatedNodes.length ? (
              <div className="max-h-44 overflow-y-auto px-3 pb-2">
                <p className="py-1 text-[10px] uppercase tracking-wider text-[#9A978E]">No geo coordinates</p>
                {unlocatedNodes.slice(0, 40).map((n) => (
                  <button
                    key={n.id}
                    type="button"
                    onClick={() => {
                      onSelectNode(n.id);
                      setLayoutMode("standard");
                    }}
                    className="block w-full truncate py-0.5 text-left text-[11px] text-[#CFCBC2] hover:text-white"
                    title={`${n.label} (${n.type}) — no observed coordinates`}
                  >
                    <span className="mr-1.5 inline-block h-1.5 w-1.5 rounded-full align-middle" style={{ background: nodeFill(n) }} />
                    {n.label}
                  </button>
                ))}
                {unlocatedNodes.length > 40 ? (
                  <p className="py-1 text-[10px] text-[#6E6B63]">…and {unlocatedNodes.length - 40} more</p>
                ) : null}
              </div>
            ) : geoNodes.length ? (
              <p className="px-3 pb-2 text-[11px] text-[#9A978E]">Every visible entity has coordinates.</p>
            ) : (
              <p className="px-3 pb-2 text-[11px] text-[#9A978E]">
                No coordinates yet — collect a domain/IP so IP geo enrichment can place entities.
              </p>
            )}
            </>) : null}
          </div>
        ) : null}

        {/* zoom / fit controls */}
        <div className="absolute right-3 top-3 z-20 flex flex-col gap-1" role="group" aria-label="View controls">
          {[
            { label: "Fit graph to view", icon: <Maximize2 size={14} aria-hidden />, fn: () => fitView(positions, visibleNodes) },
            {
              label: "Reset layout",
              icon: <RotateCcw size={14} aria-hidden />,
              fn: () => {
                setResetNonce((v) => v + 1);
                setHint("Layout reset to the current mode.");
              },
            },
            { label: "Zoom in", icon: <Plus size={14} aria-hidden />, fn: () => zoomStep(1) },
            { label: "Zoom out", icon: <Minus size={14} aria-hidden />, fn: () => zoomStep(-1) },
            {
              label: "Center on selected node",
              icon: <Crosshair size={14} aria-hidden />,
              fn: () => {
                if (selectedNodeId) centerOn(selectedNodeId);
                else setHint("Select a node first, then center on it.");
              },
            },
          ].map((b) => (
            <button
              key={b.label}
              type="button"
              title={b.label}
              aria-label={b.label}
              onClick={b.fn}
              className="flex h-8 w-8 items-center justify-center border border-[#2E2E2E] bg-[#141414] text-[#CFCBC2] hover:border-[#1E9BF0] hover:text-white"
            >
              {b.icon}
            </button>
          ))}
        </div>

        {/* legend */}
        {visibleNodes.length > 0 ? (
          <div className="absolute bottom-3 left-3 z-20 max-w-[240px] border border-[#262626] bg-[#111111]/95 px-2.5 py-2" aria-label="Graph legend">
            <span className="flex items-center justify-between">
              <span className="micro-label">Legend</span>
              <button
                type="button"
                onClick={() => setLegendOpen((v) => !v)}
                aria-expanded={legendOpen}
                className="text-[10px] text-[#9A978E] hover:text-white"
              >
                {legendOpen ? "Hide" : "Show"}
              </button>
            </span>
            {legendOpen ? (<>
            {showCommunities ? (
              <div className="mt-1.5 flex flex-wrap gap-x-3 gap-y-1">
                <span className="tnum inline-flex items-center gap-1.5 text-[10px] text-[#B8B5AC]">
                  {communityCount} communities
                </span>
                {Array.from({ length: Math.min(communityCount, COMMUNITY_COLORS.length) }, (_, i) => (
                  <span key={i} className="inline-flex items-center gap-1.5 text-[10px] text-[#B8B5AC]">
                    <span className="inline-block h-2 w-2 rounded-full" style={{ background: COMMUNITY_COLORS[i % COMMUNITY_COLORS.length] }} />
                    Community {i + 1}
                  </span>
                ))}
                {communityCount > COMMUNITY_COLORS.length ? (
                  <span className="text-[10px] text-[#6E6B63]">colours cycle every {COMMUNITY_COLORS.length}</span>
                ) : null}
              </div>
            ) : (
              <div className="mt-1.5 flex flex-wrap gap-x-3 gap-y-1">
                {allTypes
                  .filter((t) => visibleNodes.some((n) => n.type === t))
                  .slice(0, 10)
                  .map((t) => (
                    <span key={t} className="inline-flex items-center gap-1.5 text-[10px] text-[#B8B5AC]">
                      <span className="inline-block h-2 w-2 rounded-full" style={{ background: typeColor(t) }} />
                      {t}
                    </span>
                  ))}
              </div>
            )}
            <div className="mt-1.5 space-y-1 border-t border-[#222222] pt-1.5 text-[10px] text-[#B8B5AC]">
              <span className="flex items-center gap-2">
                <svg width="22" height="4" aria-hidden><line x1="0" y1="2" x2="22" y2="2" stroke="#6E6B63" strokeWidth="1.6" /></svg>
                Observed relationship
              </span>
              <span className="flex items-center gap-2">
                <svg width="22" height="4" aria-hidden><line x1="0" y1="2" x2="22" y2="2" stroke="#6E6B63" strokeWidth="1.6" strokeDasharray="4 3" /></svg>
                Low confidence (&lt; 50%)
              </span>
              {layoutMode === "geospatial" ? (
                <>
                  <span className="flex items-center gap-2">
                    <svg width="22" height="10" aria-hidden><circle cx="11" cy="5" r="3.6" fill="none" stroke="#8A867D" strokeWidth="1.2" strokeDasharray="3 2" /></svg>
                    Derived location (via resolved IPs)
                  </span>
                  <span className="flex items-center gap-2">
                    <svg width="22" height="10" aria-hidden><circle cx="11" cy="5" r="2.4" fill="#1E9BF0" /></svg>
                    Request in flight
                  </span>
                </>
              ) : null}
            </div>
            </>) : null}
          </div>
        ) : null}

        {/* minimap */}
        {visibleNodes.length > 1 ? (
          <div
            className="absolute bottom-10 right-3 z-20 border border-[#2E2E2E] bg-[#0D0D0D]/90 p-1"
            title="Minimap — click to jump the viewport"
          >
            <canvas
              ref={minimapRef}
              width={168}
              height={112}
              className="block cursor-crosshair"
              aria-label="Graph minimap. Click to center the viewport."
              role="button"
              tabIndex={0}
              onClick={(e) => {
                const ext = minimapExtentRef.current;
                const canvas = minimapRef.current;
                if (!ext || !canvas) return;
                const rect = canvas.getBoundingClientRect();
                const gx = ext.minX + ((e.clientX - rect.left) * (canvas.width / rect.width)) / ext.scale;
                const gy = ext.minY + ((e.clientY - rect.top) * (canvas.height / rect.height)) / ext.scale;
                setPan({ x: size.w / 2 - gx * zoom, y: size.h / 2 - gy * zoom });
              }}
            />
            <p className="micro-label px-0.5 pb-0.5 pt-1 text-center">Minimap</p>
          </div>
        ) : null}

        {/* coordinates readout (diagnostic, honest) */}
        <div className="pointer-events-none absolute bottom-3 right-3 z-10 hidden text-[10px] text-[#55534C] sm:block">
          <span className="tnum">zoom {Math.round(zoom * 100)}%</span>
        </div>
      </div>

      {/* selected edge quick strip */}
      {selectedEdge ? (
        <div className="flex flex-wrap items-center gap-2 border-t border-[#262626] bg-[#0E1D29] px-3 py-1.5 text-[11px] text-[#BFE1FA]" role="status">
          <span className="font-medium">Relationship selected:</span>
          <span>
            {nodeById.get(selectedEdge.source)?.label ?? selectedEdge.source} — {selectedEdge.type} →{" "}
            {nodeById.get(selectedEdge.target)?.label ?? selectedEdge.target}
          </span>
          <span className="tnum text-[#7FC4F5]">confidence {fmtConf(selectedEdge.confidence)}</span>
          <span className="text-[#7FC4F5]">Full details in the right panel.</span>
        </div>
      ) : null}

      {/* ---------- timeline ---------- */}
      <TimelinePanel
        key={activitiesSignal}
        nodes={nodes}
        evidence={evidence}
        selectedNodeId={selectedNodeId}
        onSelectNode={(id) => {
          onSelectNode(id);
          onSelectEdge(null);
        }}
        onEvidenceClick={onEvidenceClick}
        cutoff={cutoff}
        onCutoffChange={onCutoffChange}
      />
    </div>
  );
}
