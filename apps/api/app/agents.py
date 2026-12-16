"""Deterministic multi-agent pipeline for free-text (query) collections.

Three bounded agents with typed I/O, persisted as AgentRun rows:
  - planner:   expands the query into the sub-queries/candidates that were run
  - extractor: pulls domain/email/url mentions out of collected evidence text
  - verifier:  checks relationship provenance (every edge must cite evidence)
               and counts unverified entities for analyst review

These are deterministic, evidence-bound steps — not autonomous free-running
agents. They never make network calls of their own.
"""
import re

_DOMAIN_RE = re.compile(r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|co|ai|dev|app|info|biz)\b", re.I)
_EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+\-]{1,64}@[a-zA-Z0-9.\-]{1,255}\.[a-zA-Z]{2,}\b")
_URL_RE = re.compile(r"https?://[^\s\"'<>]+")


def planner_agent(query: str, results) -> dict:
    from . import collectors

    return {
        "query": query,
        "candidate_domains": collectors._candidate_domains(query)[:24],
        "sources_planned": ["web_search", "wikidata", "sec_edgar",
                            "github_org", "domain_discovery"],
        "sources_ran": [r.source_id for r in results],
        "sources_succeeded": [r.source_id for r in results if r.status == "success"],
    }


def extractor_agent(results) -> dict:
    domains, emails, urls = set(), set(), set()
    for r in results:
        text = r.raw_text or ""
        if not text:
            try:
                import json as _json

                text = _json.dumps(r.records, default=str)
            except Exception:
                text = ""
        domains.update(m.lower() for m in _DOMAIN_RE.findall(text))
        emails.update(m.lower() for m in _EMAIL_RE.findall(text))
        urls.update(m.rstrip(").,") for m in _URL_RE.findall(text))
    return {
        "mentioned_domains": sorted(domains)[:50],
        "mentioned_emails": sorted(emails)[:20],
        "mentioned_urls": sorted(urls)[:30],
        "counts": {"domains": len(domains), "emails": len(emails), "urls": len(urls)},
    }


def verifier_agent(entities, relationships) -> dict:
    missing_evidence = [r.id for r in relationships if not (r.evidence_ids or [])]
    unverified = [e.id for e in entities if (e.verification or "unverified") != "verified"]
    return {
        "relationships_checked": len(relationships),
        "edges_missing_evidence": missing_evidence,
        "entities_checked": len(entities),
        "unverified_entities": len(unverified),
        "verdict": "ok" if not missing_evidence else "review_required",
    }


def graph_analyst_agent(entities, relationships) -> dict:
    degree = {}
    for r in relationships:
        degree[r.source_entity_id] = degree.get(r.source_entity_id, 0) + 1
        degree[r.target_entity_id] = degree.get(r.target_entity_id, 0) + 1
    by_id = {e.id: e for e in entities}
    ranked = sorted(degree.items(), key=lambda kv: -kv[1])
    hubs = [{"entity": (by_id.get(i).normalized_value if by_id.get(i) else i),
             "degree": d} for i, d in ranked[:5]]
    orphans = [e.normalized_value for e in entities if degree.get(e.id, 0) == 0][:10]
    return {"hubs": hubs, "orphan_entities": orphans,
            "relationship_types": sorted({r.type for r in relationships})}


def report_writer_agent(db, workspace_id, user_id, query, results, entities, relationships):
    """Draft a persisted report from a free-text collection (versioned)."""
    from .models import Report, ReportVersion

    lines = [f"Automatic draft for query: {query}", ""]
    for r in results:
        lines.append(f"- {r.source_id}: {r.status} ({len(r.records)} record(s))")
    lines.append("")
    ga = graph_analyst_agent(entities, relationships)
    if ga["hubs"]:
        lines.append("Most connected entities:")
        lines += [f"- {h['entity']} (degree {h['degree']})" for h in ga["hubs"]]
    lines.append("")
    lines.append("Analyst review required: this draft is machine-assembled from "
                 "collected evidence; verify every claim against the cited evidence "
                 "before external use.")
    body = "\n".join(lines)
    rep = Report(workspace_id=workspace_id, investigation_id=None,
                 title=f"Auto-draft: {str(query)[:80]}", body=body,
                 status="draft", version=1, created_by=user_id)
    db.add(rep)
    db.flush()
    db.add(ReportVersion(report_id=rep.id, version=1, title=rep.title,
                         body=body, status="draft", created_by=user_id))
    db.flush()
    return {"report_id": rep.id, "title": rep.title, "version": 1}


def run_agents(db, workspace_id, user_id, query, results, entities, relationships):
    from .models import AgentRun

    outputs = [
        ("planner", planner_agent(query, results)),
        ("extractor", extractor_agent(results)),
        ("verifier", verifier_agent(entities, relationships)),
        ("graph_analyst", graph_analyst_agent(entities, relationships)),
    ]
    try:
        outputs.append(("report_writer",
                        report_writer_agent(db, workspace_id, user_id, query,
                                            results, entities, relationships)))
    except Exception:
        pass
    rows = []
    for name, output in outputs:
        row = AgentRun(workspace_id=workspace_id, user_id=user_id, agent_name=name,
                       target=str(query)[:500], status="completed", output=output)
        db.add(row)
        rows.append(row)
    db.flush()
    return rows
