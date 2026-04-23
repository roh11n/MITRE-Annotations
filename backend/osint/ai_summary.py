"""AI Executive Summary powered by Claude Sonnet 4.5 via Emergent LLM Key."""
import os
import uuid
from emergentintegrations.llm.chat import LlmChat, UserMessage


SYSTEM_PROMPT = """You are a senior security analyst writing a 1-paragraph executive
summary of an OSINT scan for a CISO-level audience. Be concise (max 180 words),
factual, and avoid hype. Focus on:
  - Target + brand identity
  - Risk severity and top drivers (exposed endpoints, CVEs, leaked creds, impersonators)
  - Social-media / image impersonation volume (suspicious vs total)
  - Historical presence (Wayback snapshots if available)
  - GitHub leaks if any
  - 1-2 concrete recommendations at the end

Output plain markdown (no headings). Do not invent facts. If a section is empty, skip it."""


def _compact_findings(result: dict) -> dict:
    """Reduce the full scan result to only signals worth feeding to the LLM."""
    out: dict = {}
    out["target"] = result.get("target")
    if (r := result.get("risk")):
        out["risk"] = {"score": r.get("risk_score"), "severity": r.get("severity"), "reasons": (r.get("reasons") or [])[:5]}
    if (d := result.get("domain")):
        out["domain"] = {"registrar": d.get("registrar"), "registrant": d.get("registrant"),
                         "registered": d.get("registration_date"), "expires": d.get("expiry_date")}
    if (wb := result.get("wayback")):
        out["wayback"] = {"total": wb.get("total_snapshots"),
                          "first": wb.get("first_snapshot"), "last": wb.get("last_snapshot")}
    if (sm := result.get("social_monitor")):
        out["social"] = {"brand": sm.get("brand"),
                         "total_hits": sm.get("total_hits"),
                         "suspicious": sm.get("total_suspicious"),
                         "official": sm.get("total_official"),
                         "top_suspicious": [
                             {"handle": h.get("handle"), "url": h.get("url"), "reasons": h.get("reasons")}
                             for p in (sm.get("platforms") or [])
                             for h in (p.get("hits") or [])
                             if h.get("classification") == "SUSPICIOUS"
                         ][:5]}
    if (img := result.get("image_search")):
        out["images"] = {"total": img.get("total")}
    if (gh := result.get("github_leaks")):
        nonempty = [g for g in gh if g.get("results")]
        out["github_leaks"] = {"queries_with_hits": len(nonempty),
                               "sample_urls": [r.get("url") for g in nonempty for r in g.get("results") or []][:5]}
    if (cves := result.get("cves")):
        critical = [c for c in cves if (c.get("severity") or "").upper() in ("CRITICAL", "HIGH")]
        if critical:
            out["critical_cves"] = [{"id": c.get("cve_id"), "score": c.get("cvss_score"), "severity": c.get("severity")} for c in critical[:5]]
    if (dirs := result.get("directories")):
        exposed = [{"host": d.get("host"), "paths": [e.get("path") for e in (d.get("entries") or [])[:5]]} for d in dirs if d.get("entries")]
        if exposed:
            out["exposed_directories"] = exposed[:3]
    return out


async def generate_summary(scan_doc: dict) -> dict:
    """Generate a markdown executive summary. Returns {'text': str, 'model': str}."""
    api_key = os.environ.get("EMERGENT_LLM_KEY")
    if not api_key:
        return {"text": "AI summary unavailable — EMERGENT_LLM_KEY not configured.", "model": None}
    findings = _compact_findings(scan_doc.get("result") or {})
    chat = LlmChat(
        api_key=api_key,
        session_id=f"osint-summary-{scan_doc.get('id') or uuid.uuid4()}",
        system_message=SYSTEM_PROMPT,
    ).with_model("anthropic", "claude-sonnet-4-5-20250929")
    msg = UserMessage(text=f"Scan findings (JSON):\n\n{findings}\n\nWrite the executive summary now.")
    try:
        resp = await chat.send_message(msg)
        return {"text": str(resp).strip(), "model": "claude-sonnet-4-5"}
    except Exception as e:
        return {"text": f"AI summary failed: {e!s}", "model": None}
