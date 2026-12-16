# TRACE Web — Investigation Workstation

Next.js 15 (App Router) + React 19 + TypeScript frontend for the TRACE API. This app is standalone: it talks to the backend only through `NEXT_PUBLIC_API_URL` (default `http://localhost:8000`). It runs as a native Node process (Node 22 tested).

## Stack choices

- **Tailwind CSS v4** via `@tailwindcss/postcss` (CSS-first config in `app/globals.css`); no `tailwind.config` file needed.
- **Plain `fetch` client** (`lib/api.ts`) instead of React Query; explicit load/error state per view. State lives in `components/Workstation.tsx`.
- **d3-force** for the standard graph layout; everything else (SVG rendering, map, layouts, exports) is custom.
- **lucide-react** icons. System font stack; no webfont download at build.

## Run

```bash
npm install
npm run dev        # http://localhost:3000
npm run build      # production build (Next 15 standalone output)
npm run typecheck  # tsc --noEmit
npm test           # Vitest unit/component tests (vitest run)
npm run start      # serve production build
```

Set `NEXT_PUBLIC_API_URL` (see `.env.local.example`, or the repo-root `.env.example`) if the API is not on `http://localhost:8000`. It is embedded in the client bundle at build time — rebuild after changing it. From the repo root, `scripts/run-dev.ps1` starts both API and web.

## Authentication

- Login/register (and MFA step-up / OIDC SSO) set the HttpOnly `trace_token` cookie; API calls use `credentials: "include"`. The client does not persist bearer tokens in `localStorage`; any legacy `trace_token` value is removed on load. A cached user profile and UI preferences (workspace/investigation selection, Simple/Expert mode) are kept in `localStorage`.
- MFA: when login returns `mfa_required`, the gate shows a code/recovery-code step (`POST /api/v1/auth/mfa/login`). OIDC: when configured, the gate shows an SSO button (`GET /api/v1/auth/oidc/login`); the callback sets the cookie and redirects to `FRONTEND_ORIGIN`.
- Any API `401` clears the cached profile and returns to the sign-in gate. Sign out calls `POST /api/v1/auth/logout`.

## Layout

Single client-side workstation shell (`components/Workstation.tsx`): 56px icon rail + collapsible section list + header (workspace / investigation selectors, API health, Simple/Expert mode toggle). A **Simple** mode presents a focused set of views (Overview, Search, Investigations, Graph, AI Analyst, Reports); **Expert** mode exposes all views grouped as Workspace, Intelligence, Operations, Output.

| Route view | Backed by |
|---|---|
| Overview | `/health`, `/sources`, entities/evidence/alerts counts, `POST /collect`, egress/IP-concealment panel |
| Search | `GET /search`, `GET /entities/{id}` |
| Investigations | `POST/GET/PATCH /investigations` |
| Graph | `GET /graph`, `GET /entities/{id}`, `GET /evidence`, `POST /collect` |
| Entities | `GET /entities`, `GET /entities/{id}`, `POST /entities/merge` |
| Threat Intel | `POST /collect` (CVE / `.onion`), evidence scan, Dark Web monitor (Tor-only `.onion` targets) + Ahmia link-out |
| Monitoring | `/monitoring/watches`, `/monitoring/watch`, `/monitoring/run`, `/monitoring/alerts` |
| Evidence | `GET /evidence`, `POST /evidence/upload`, `DELETE /evidence/{id}` |
| AI Analyst | `POST /copilot/ask` (auto-research chip when collection was triggered) |
| Control Center | Admin-only (`owner`/`admin`): settings, worker, Tor, migrations, preflight, deployment configs/drill, backup, usage, evals, benchmarks, agents, retention, index rebuild |
| Reports | Persisted report authoring (`/reports` create/get/patch/versions/export) + investigation export JSON/CSV/HTML/PDF |
| Sources | `GET /sources`, `GET /health` |
| Audit | `GET /audit` |

## Graph features

All graph interactions run client-side over the loaded graph (server-capped at `limit` default 300, max 1000, with `truncated` flag and leaf aggregation):

- **Layouts:** Standard (d3-force with collision, degree sizing, component separation), Hierarchical, Grouping, and **Geospatial world map** (geo-located entities only, curved arcs, animated request pulses while collections are in flight, minimap, dashed rings for derived-location domains, explicit unlocated-entities list — never fake-placed).
- **Analysis:** community detection toggle, BFS **Find Path**, focus filters (type/relationship/confidence/time window), in-graph search, timeline with playhead filtering by first-seen, entity/edge side panels.
- **Exports:** GraphML, JSON, CSV, and HTML of the filtered graph.
- **Interaction:** drag, pan, wheel zoom, keyboard navigation (arrows, `+`/`-`, `Esc`), double-click highlight, linked-entity highlighting.

## Backend-contract notes

- **Investigations:** create sends `{workspace_id, title, scope, targets[]}`; PATCH sends `{status}` (`draft | running | paused | completed | cancelled`). Resume sends `running`.
- **Monitoring:** watch create sends `{workspace_id, target, ...}`; checks run on demand or via the worker scheduler; watches/alerts reload after adding/running.
- **Evidence:** list calls `GET /evidence?workspace_id=&limit=` (and `investigation_id=` where scoped); filters happen client-side. Upload posts multipart to `/evidence/upload`.
- **Reports:** author persisted reports and inspect version history; investigation export defaults to the selected investigation id with a manual override field (also accepts persisted report ids).
- **Confidence:** values > 1 are treated as percentages (e.g., `87` → 87%); the low-confidence dashed-edge threshold is 50%.
- **Entity detail:** `/entities/{id}` may return `relationships`/`evidence`; the panel merges with graph-derived relationships.

## Security headers / CSP

`next.config.mjs` sets `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY` and `Permissions-Policy` on all routes. The production CSP is `default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self' <NEXT_PUBLIC_API_URL origin if set>; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'`. Development-only relaxations (`'unsafe-eval'`, `ws:`/`wss:`) are gated on `NODE_ENV=development`. The generated Caddy/nginx templates from the Control Center add the same headers at the proxy.

## Verification

- `npm test` — Vitest unit/component suite: **3 files, 77 tests passed** (`lib/utils.test.ts`, `lib/api.test.ts`, `components/ui.test.tsx`); exit 0.
- `npm run typecheck` — exit 0.
- `npm run build` — exit 0 (Next 15.5.29, routes `/`, `/_not-found`, `/icon.svg`, 172 kB first load).
- Browser QA: `apps/api/scripts/probe_visual.py` and `probe_admin.py` (Playwright + Brave, QA-only dependency in the backend venv) verified every view, Simple/Expert mode, graph/geospatial map/pulses, communities, copilot auto-research, Control Center (admin pass + analyst denial), 0 page errors, 0 horizontal overflow at 1440×900 and 768×1024.
- See [`../../docs/TESTING_STRATEGY.md`](../../docs/TESTING_STRATEGY.md) for the full test strategy.
