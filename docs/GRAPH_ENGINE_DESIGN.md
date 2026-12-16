# TRACE Graph Engine Design

**Last updated:** 2026-12-16
**Status:** Backend graph endpoint and frontend visualization are implemented and tested (browser QA + API tests). This document reflects `apps/api/app/routes.py`, `apps/api/app/models.py`, and `apps/web/components/GraphView.tsx` in the final code.

## Model

- **Nodes** are `entities`: `id`, `workspace_id`, `type` (domain, ip, url, organization, certificate, vulnerability, document, email, phone, username, crypto_address, location, person, …), `normalized_value`, `display_value`, `confidence` (0–1), `verification` (default `unverified`), `meta` JSON (including `geo` and `aggregated_leaves`), `first_seen`, `last_seen`.
- **Edges** are `relationships`: `id`, `workspace_id`, `investigation_id?`, `source_entity_id`, `target_entity_id`, `type`, `confidence`, `evidence_ids` JSON list, `first_seen`, `last_seen`. Unique per `(workspace_id, source, target, type)`.
- **Edges are evidence-backed and non-authoritative.** A relationship records an observed link with confidence and evidence ids (`resolves_to`, `presents`, `issued_for`, `subdomain_of`, `mx_to`, `ns_to`, `references`, `hosts`, `located_at`, …); it never asserts confirmed ownership. Shared IPs/certificates do not prove common ownership.

## Server Query Path (`GET /api/v1/graph`)

- Parameters: `workspace_id?`, `investigation_id?`, `limit` 1–1000 (default **300**), `aggregate_leaves=true|false`.
- Nodes are relevance-ranked (degree × 2 + type weight + confidence); the server caps the response at `limit`, returns `truncated` when more nodes exist, plus `count` and `aggregated_leaves`.
- **Leaf aggregation:** pendant `url`/`document` leaves fold into their neighbor's `meta.aggregated_leaves` and `meta.samples` so hub entities remain readable.
- Scoping: all queries filter by workspace membership (404 for non-members); optional investigation filter limits nodes/edges to that investigation's relationships/evidence.
- Geo data is returned in entity `meta.geo` (observed for IPs, derived for domains with `geo_source=derived_from_resolved_ip`); entities without coordinates remain unlocated.

## Frontend Rendering

Rendering is custom SVG + `d3-force` (React 19, Next 15) with no heavyweight graph library (see [`adr/0002-graph-rendering.md`](adr/0002-graph-rendering.md)).

### Layouts

| Layout | Behavior |
|---|---|
| **Standard** | d3-force layout with collision, degree-based sizing, and connected-component separation |
| **Hierarchical** | Layer/level-based arrangement of the graph |
| **Grouping** | Groups nodes by entity type/group for cluster inspection |
| **Geospatial** | World-map canvas plotting only geo-located entities: curved arcs, animated request pulses during in-flight collections, minimap, dashed rings for derived-location domains, and an explicit **unlocated entities list** (never fake-placed) |

### Analysis & Interaction

- **Communities:** client-side community detection over the loaded graph with a toggle (verified live rendering "3 communities").
- **GraphML export:** download the current graph for external tools (Gephi, yEd, NetworkX).
- **Focus filters:** filter by entity type, relationship type, confidence, time window, and focus on a node's neighborhood.
- **Path finding:** BFS shortest path between two entities.
- **Timeline:** playhead filters nodes by first-seen time.
- **Search / selection:** in-graph search, entity and edge side panels with evidence and relationships, keyboard navigation (arrows, `+`/`-`, `Esc`), drag, pan, wheel zoom, double-click to highlight connections.
- **Exports:** filtered graph export as JSON, CSV, and HTML (escaped HTML/CSV values; CSV cells that could trigger spreadsheet formula injection are neutralized via the server-side `_csv_safe` rule when exported through the report API — see `SECURITY.md`).
- **Collection overlay:** UI-triggered collections show animated request pulses on the map while requests are in flight.

## Performance & Limits

- API benchmark measurements (health/search/graph/entities latency) are recorded in [`PERFORMANCE_REPORT.md`](PERFORMANCE_REPORT.md) using the dashboard benchmark runner on the demo dataset.
- There is **no dedicated large-graph rendering benchmark** (e.g., thousands of nodes in the browser); the server cap (`limit` default 300, max 1000) plus leaf aggregation bounds payloads. Revisit rendering strategy if large-graph workloads become common.
- Server-side graph queries use workspace/investigation indexes; no graph database is used.

## Entity Merge Impact on Graphs

`POST /api/v1/entities/merge` (same type only) merges duplicate entities: relationships are re-pointed and deduplicated, evidence metadata entity ids are rewritten, metadata is merged, and the higher confidence is kept. The graph endpoint reflects the merged entity immediately.
