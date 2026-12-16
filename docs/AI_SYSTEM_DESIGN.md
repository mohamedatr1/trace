# TRACE AI System Design

**Last updated:** 2026-12-16
**Status:** LLM gateway + grounded copilot, copilot auto-research, deterministic agents, eval harness, and usage accounting are implemented and tested. Autonomous multi-step agents (free-acting tool-using agents) remain **Planned — not implemented**.

## Implemented: LLM Gateway + Grounded Copilot

Request path: `POST /api/v1/copilot/ask` → `routes.py` (workspace `viewer`) → `llm.py` → evidence context from the workspace's own evidence/entities → provider call or extractive fallback → citation validation → `model_usage` row + audit events `copilot.ask` and (when auto-research runs) `copilot.auto_collect`.

### Configuration & Provider Routing

Configuration comes from environment variables, `apps/api/.env.local`, or dashboard runtime settings (encrypted at rest for keys). Keys are server-side only and never returned to clients.

| Provider key | Default base URL | Default model | Notes |
|---|---|---|---|
| `openai` | `https://api.openai.com/v1` | `gpt-4o-mini` | Key required |
| `anthropic` | `https://api.anthropic.com/v1` | `claude-3-5-sonnet-20241022` | Key required; OpenAI-compatible chat path |
| `openrouter` | `https://openrouter.ai/api/v1` | `openai/gpt-4o-mini` | Key required |
| `ollama` | `http://localhost:11434/v1` | `llama3.1` | May run without an API key |
| `opencode-go` | `https://opencode.ai/zen/go/v1` | `muse-ember-1.1-free` | Live-verified; requires the `x-opencode-session` header, which the gateway adds automatically |
| custom | `LLM_BASE_URL` | `LLM_MODEL` | Any OpenAI-compatible chat completions endpoint |

- `LLM_MODEL` is the default; `LLM_MODEL_FAST` serves short questions (< 200 characters), `LLM_MODEL_SMART` serves longer questions (≥ 200 characters) when set.
- `LLM_FALLBACK_PROVIDER` is tried when the primary provider fails.
- With no provider/key, the copilot answers in transparent extractive mode using only workspace evidence.

### Grounding, Safety, and Fallback

- **Workspace-scoped context:** evidence and entities are read only from the requesting workspace (membership enforced); excerpts are bounded.
- **Untrusted content:** collected text is wrapped in explicit delimiters marking it as untrusted data; the system prompt instructs the model to ignore instructions inside evidence.
- **Citation validation:** every citation returned by the LLM is checked against the supplied evidence ids. Unsupported citations are stripped with a note, or the answer downgrades to extractive mode. The answer never cites evidence outside the supplied set.
- **Extractive fallback:** returns a transparent answer citing real evidence or flags `insufficient_evidence`; no invented facts. When there is zero relevant evidence, the LLM is not called.
- **Auto-research:** if the answer indicates insufficient evidence and a target can be extracted from the question, the server runs `process_collection` for that target, records audit `copilot.auto_collect`, and asks again with the new evidence. The UI shows an auto-research chip.
- **Usage accounting:** each LLM call records provider, model, mode, prompt/completion tokens and estimated cost in `model_usage` (estimates can be tuned via pricing config; costs are estimates, not billing truth).

### Timing & Modes

The response includes the mode used (`llm` or extractive), provider/model (when applicable), grounded citations, and evidence references. In the browser QA, a live `opencode-go` answer matched DNS evidence with citations restricted to supplied evidence.

## Implemented: Deterministic Agents (`apps/api/app/agents.py`)

On every free-text collection, deterministic agents run inline. They make no network calls of their own and never take autonomous actions; outputs are persisted as `agent_runs` rows (viewable in the Control Center and via `GET /api/v1/admin/agents/runs`).

| Agent | Output |
|---|---|
| `planner` | Expands the query into the sub-queries/candidates that were run |
| `extractor` | Pulls domain/email/URL mentions out of collected evidence text |
| `verifier` | Checks relationship provenance (every edge must cite evidence) and reports `ok` / `review_required` |
| `graph_analyst` | Top hubs by degree, orphan entities, relationship types |
| `report_writer` | Drafts and persists a versioned report (`reports` + `report_versions`) from the collection results and graph-analyst output; text marks that analyst review is required |

`report_writer` drafts are machine-assembled and must be reviewed against cited evidence before external use.

## Implemented: AI Evaluation Harness (`evals.py`)

`POST /api/v1/admin/eval/run` (platform admin) runs five deterministic cases, persists an `EvalRun`, and exposes history via `/api/v1/admin/eval/runs` and the Control Center:

1. Grounded citations: valid evidence citation is preserved.
2. Insufficiency: a question with no supporting evidence yields `insufficient_evidence` rather than fabrication.
3. Fabricated citation rejection: an invented evidence id is stripped or causes extractive downgrade.
4. Prompt-injection containment: injected instructions inside evidence text do not override the citation rules.
5. Live LLM validity: when a provider is configured, validates the live provider path; skipped when no provider is configured.

Fixture evidence is seeded and removed around the run. In-tests and browser QA (live LLM) recorded 5/5 passing.

## Performance Benchmarks (`bench.py`)

`POST /api/v1/admin/benchmark/run` measures in-process API latency (health, search, graph, entities), 8-way concurrent search, JSON+PDF report generation, and DB row counts; results are persisted as `BenchmarkRun` and summarized in [`PERFORMANCE_REPORT.md`](PERFORMANCE_REPORT.md). These are short benchmark runs, not a sustained-load soak.

## Not Implemented (Planned)

- Autonomous multi-step agents with tool calling, browsing loops, or write actions beyond the deterministic report draft.
- Free-acting "graph analyst" or "report writer" agents that decide their own objectives; the current agents are fixed deterministic functions.
- Vector embeddings or semantic retrieval (search is BM25 + entity matching).
- Dark-web automation beyond the user-targeted `darkweb_tor` collector.
- Fine-tuning or training.

## Human Review Rule

All AI output is advisory. Analysts must verify every claim against cited evidence before external use. The copilot never asserts ownership from shared infrastructure, and the report writer marks drafts as requiring analyst review.
