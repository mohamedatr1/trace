# ADR 0002: Custom SVG/d3-force Graph Rendering Instead of Sigma.js

- **Status:** Accepted (implemented; revisit if large-graph rendering becomes a requirement)
- **Date:** 2026-12-15 (updated 2026-12-16 for geospatial/communities/GraphML and benchmark status)
- **Deciders:** Frontend owners (decision observed in `apps/web/components/GraphView.tsx`; rationale documented from the codebase)

## Context

TRACE visualizes an evidence-backed entity graph: workspace-scoped nodes (domain, ip, url, organization, certificate, vulnerability, document, email, phone, username, crypto_address, location, person) and evidence-carrying edges returned by `GET /api/v1/graph` with a server cap (`limit` default 300, max 1000), relevance ranking, leaf aggregation, and a `truncated` flag. The UI needs:

- deterministic layouts: standard force (collision/degree sizing/component separation), hierarchical, grouping, and a **geospatial world map** (arcs, pulses, minimap, derived-location rings, unlocated list);
- analysis/interaction: communities toggle, GraphML export, path finding, timeline, focus filters, evidence/entity side panels, JSON/CSV/HTML export;
- reliable builds in a constrained environment (Next.js 15, React 19, Node 22, npm in CI);
- full control over untrusted entity labels (all collected content is untrusted) and no heavyweight runtime dependency whose API/version churn risks build failures.

## Options Considered

1. **Sigma.js (+ graphology)** — WebGL rendering scales to large graphs, but adds significant dependencies and API churn, complicates custom map/pulse overlays, and was more than needed for a server-capped graph (≤1000 nodes, default 300).
2. **Cytoscape.js** — mature layout/analysis ecosystem, but larger bundle and layout performance constraints; custom geospatial overlay would still be bespoke.
3. **Custom SVG + d3-force** — direct control over rendering, interactions, accessibility labels, geospatial overlay and exports; small dependency footprint (`d3-force` plus React SVG); build verified with Next 15/React 19; server caps payload size.
4. **Canvas/custom WebGL** — fast at scale but high implementation cost for interaction, tooltips, accessibility and map overlays.

## Decision

Use **custom SVG rendering with `d3-force` layout** (plus deterministic layouts computed client-side). All graph interactions, community detection, geospatial map, and exports are implemented in `GraphView.tsx`/supporting components. The backend caps graph responses and folds pendant leaves to keep payloads bounded.

## Consequences

**Positive**

- Verified production build, typecheck, and browser QA; zero page errors across views.
- Full control over untrusted labels (React escaping) and exports (HTML escaping).
- Geospatial map, pulses, minimap, communities, GraphML export, path finding and timeline implemented without extra graph libraries.
- Clear, reviewable code path for security and accessibility.

**Negative / Trade-offs**

- SVG DOM node count bounds comfortable graph size; thousands of visible nodes would stress rendering. Server cap (default 300, max 1000) plus leaf aggregation mitigates this.
- Custom layout/interaction code is maintained in-house.
- **No dedicated large-graph rendering benchmark exists.** API latency is measured by the dashboard benchmark runner (`docs/PERFORMANCE_REPORT.md`), but browser rendering at scale is unmeasured; benchmark before adopting larger limits.

## Revisit Triggers

- Product requirement to display thousands of nodes/edges smoothly in the browser.
- Browser rendering benchmark shows SVG layout/paint bottlenecks.
- Need for advanced graph analytics (centrality, clustering at scale, layout stability across large updates).

## Related

- Graph API and model: [`../GRAPH_ENGINE_DESIGN.md`](../GRAPH_ENGINE_DESIGN.md), [`../API_REFERENCE.md`](../API_REFERENCE.md).
- Performance: [`../PERFORMANCE_REPORT.md`](../PERFORMANCE_REPORT.md).
