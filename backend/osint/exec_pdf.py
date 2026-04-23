"""Polished 2-page executive PDF report using WeasyPrint."""
from jinja2 import Template
from weasyprint import HTML


EXEC_TEMPLATE = Template(r"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Executive Report — {{ target }}</title>
<style>
@page { size: A4; margin: 14mm 14mm 18mm 14mm; @bottom-right { content: "Page " counter(page) " of " counter(pages); font-family: 'Helvetica'; font-size: 9pt; color: #666; } }
body { font-family: 'Helvetica', sans-serif; color: #0f172a; font-size: 10.5pt; }
h1 { color: #0891b2; font-size: 22pt; margin: 0 0 2pt 0; letter-spacing: -0.02em; }
h2 { color: #0891b2; font-size: 12pt; text-transform: uppercase; letter-spacing: 0.06em; margin: 14pt 0 6pt 0; border-bottom: 1.5px solid #0891b2; padding-bottom: 2pt; }
h3 { font-size: 10.5pt; margin: 10pt 0 4pt 0; color: #334155; }
.meta { color: #64748b; font-size: 9pt; }
.risk-banner { padding: 10pt; border-left: 4px solid {{ risk_color }}; background: {{ risk_bg }}; margin: 10pt 0; }
.risk-score { font-size: 28pt; font-weight: 700; color: {{ risk_color }}; line-height: 1; }
.risk-sev { font-size: 10pt; text-transform: uppercase; letter-spacing: 0.08em; color: {{ risk_color }}; font-weight: 600; }
.grid { display: table; width: 100%; border-collapse: collapse; margin: 6pt 0; }
.grid .row { display: table-row; }
.grid .cell { display: table-cell; padding: 5pt 8pt; border: 1px solid #e2e8f0; font-size: 9.5pt; vertical-align: top; }
.grid .k { color: #64748b; text-transform: uppercase; font-size: 8pt; letter-spacing: 0.05em; width: 28%; background: #f8fafc; }
.kpi { display: table; width: 100%; margin: 8pt 0; }
.kpi .cell { display: table-cell; padding: 8pt; text-align: center; border: 1px solid #e2e8f0; width: 25%; }
.kpi .val { font-size: 18pt; font-weight: 700; color: #0891b2; }
.kpi .lbl { font-size: 8pt; color: #64748b; text-transform: uppercase; letter-spacing: 0.05em; margin-top: 3pt; }
ul.tight { margin: 4pt 0 6pt 18pt; padding: 0; }
ul.tight li { margin: 2pt 0; font-size: 9.5pt; }
.bad { color: #dc2626; font-weight: 600; }
.good { color: #16a34a; }
.muted { color: #64748b; }
.ai-summary { background: #f0f9ff; border-left: 3px solid #0891b2; padding: 8pt 10pt; margin: 8pt 0; font-size: 10pt; line-height: 1.5; }
.small { font-size: 8.5pt; color: #64748b; }
table.list { width: 100%; border-collapse: collapse; margin: 4pt 0 8pt 0; font-size: 9pt; }
table.list th { background: #f1f5f9; text-align: left; padding: 4pt 6pt; border-bottom: 1.5px solid #cbd5e1; font-size: 8pt; text-transform: uppercase; letter-spacing: 0.05em; color: #475569; }
table.list td { padding: 4pt 6pt; border-bottom: 1px solid #e2e8f0; vertical-align: top; word-break: break-all; }
.footer { margin-top: 12pt; font-size: 8pt; color: #94a3b8; text-align: center; border-top: 1px solid #e2e8f0; padding-top: 6pt; }
</style></head><body>

<h1>OSINT EXECUTIVE REPORT</h1>
<p class="meta">Target: <strong>{{ target }}</strong> &nbsp;&middot;&nbsp; Mode: {{ mode }} &nbsp;&middot;&nbsp; Scan: {{ timestamp }}</p>

<div class="risk-banner">
  <div class="risk-score">{{ risk_score }}/100</div>
  <div class="risk-sev">{{ risk_severity }}</div>
  {% if risk_reasons %}
  <ul class="tight">{% for r in risk_reasons[:4] %}<li>{{ r }}</li>{% endfor %}</ul>
  {% endif %}
</div>

{% if ai_summary %}
<h2>Executive Summary (AI)</h2>
<div class="ai-summary">{{ ai_summary }}</div>
{% endif %}

<h2>Key Indicators</h2>
<div class="kpi">
  <div class="cell"><div class="val">{{ kpi.suspicious }}</div><div class="lbl">Suspicious<br>accounts</div></div>
  <div class="cell"><div class="val">{{ kpi.social_total }}</div><div class="lbl">Social<br>mentions</div></div>
  <div class="cell"><div class="val">{{ kpi.image_total }}</div><div class="lbl">Brand images<br>(Google)</div></div>
  <div class="cell"><div class="val">{{ kpi.critical_cves }}</div><div class="lbl">Critical /<br>High CVEs</div></div>
</div>
<div class="kpi">
  <div class="cell"><div class="val">{{ kpi.github_leaks }}</div><div class="lbl">GitHub<br>leak hits</div></div>
  <div class="cell"><div class="val">{{ kpi.live_hosts }}</div><div class="lbl">Live<br>hosts</div></div>
  <div class="cell"><div class="val">{{ kpi.subdomains }}</div><div class="lbl">Sub-<br>domains</div></div>
  <div class="cell"><div class="val">{{ kpi.wayback_years }}</div><div class="lbl">Years<br>archived</div></div>
</div>

{% if domain %}
<h2>Identity</h2>
<div class="grid">
  <div class="row"><div class="cell k">Registrar</div><div class="cell">{{ domain.registrar or '—' }}</div></div>
  <div class="row"><div class="cell k">Registrant</div><div class="cell">{{ domain.registrant or '—' }}</div></div>
  <div class="row"><div class="cell k">Registered</div><div class="cell">{{ domain.registration_date or '—' }}</div></div>
  <div class="row"><div class="cell k">Expires</div><div class="cell">{{ domain.expiry_date or '—' }}</div></div>
  {% if wayback %}
  <div class="row"><div class="cell k">First archived</div><div class="cell">{{ wayback.first_snapshot or '—' }} &nbsp;·&nbsp; Last: {{ wayback.last_snapshot or '—' }} &nbsp;·&nbsp; {{ wayback.total_snapshots }} snapshots</div></div>
  {% endif %}
</div>
{% endif %}

{% if top_suspicious %}
<h2>Top Suspicious Social Accounts</h2>
<table class="list">
  <tr><th>Handle</th><th>Platform</th><th>Score</th><th>URL</th></tr>
  {% for s in top_suspicious[:12] %}
  <tr>
    <td class="bad">@{{ s.handle or '-' }}</td>
    <td>{{ s.platform }}</td>
    <td>{{ s.score }}</td>
    <td class="small">{{ s.url }}</td>
  </tr>
  {% endfor %}
</table>
{% endif %}

{% if github_samples %}
<h2>GitHub Leaks (Sample)</h2>
<table class="list">
  <tr><th>Query</th><th>URL</th></tr>
  {% for g in github_samples[:6] %}
  <tr><td class="small">{{ g.query }}</td><td class="small">{{ g.url }}</td></tr>
  {% endfor %}
</table>
{% endif %}

{% if critical_cves %}
<h2>Critical / High CVEs</h2>
<table class="list">
  <tr><th>CVE</th><th>Severity</th><th>Score</th><th>Description</th></tr>
  {% for c in critical_cves[:8] %}
  <tr><td class="bad">{{ c.cve_id }}</td><td>{{ c.severity }}</td><td>{{ c.cvss_score }}</td><td class="small">{{ c.description[:140] if c.description else '' }}</td></tr>
  {% endfor %}
</table>
{% endif %}

<div class="footer">Generated by OSINT Pipeline &nbsp;·&nbsp; Authorised use only</div>
</body></html>""")


def _risk_color(sev: str) -> tuple[str, str]:
    m = {
        "LOW":      ("#16a34a", "#f0fdf4"),
        "MEDIUM":   ("#eab308", "#fefce8"),
        "HIGH":     ("#ea580c", "#fff7ed"),
        "CRITICAL": ("#dc2626", "#fef2f2"),
    }
    return m.get((sev or "").upper(), ("#64748b", "#f8fafc"))


def render_exec_pdf(scan_doc: dict, ai_summary: str | None = None) -> bytes:
    r = scan_doc.get("result") or {}
    risk = r.get("risk") or {}
    color, bg = _risk_color(risk.get("severity"))
    sm = r.get("social_monitor") or {}
    img = r.get("image_search") or {}

    top_suspicious: list[dict] = []
    for p in sm.get("platforms") or []:
        for h in p.get("hits") or []:
            if h.get("classification") == "SUSPICIOUS":
                top_suspicious.append({
                    "handle": h.get("handle"),
                    "platform": p.get("platform_label"),
                    "score": h.get("suspicion_score"),
                    "url": h.get("url"),
                })
    top_suspicious.sort(key=lambda x: -(x.get("score") or 0))

    github_samples: list[dict] = []
    for g in r.get("github_leaks") or []:
        for e in (g.get("results") or [])[:2]:
            github_samples.append({"query": g.get("query"), "url": e.get("url")})

    cves = r.get("cves") or []
    critical_cves = [c for c in cves if (c.get("severity") or "").upper() in ("CRITICAL", "HIGH")]

    wb = r.get("wayback") or {}
    wb_years = len(wb.get("snapshots_by_year") or {}) if wb else 0

    kpi = {
        "suspicious": sm.get("total_suspicious", 0),
        "social_total": sm.get("total_hits", 0),
        "image_total": img.get("total", 0),
        "critical_cves": len(critical_cves),
        "github_leaks": sum(len(g.get("results") or []) for g in (r.get("github_leaks") or [])),
        "live_hosts": len(r.get("live_hosts") or []),
        "subdomains": len(r.get("subdomains") or []),
        "wayback_years": wb_years,
    }

    html = EXEC_TEMPLATE.render(
        target=r.get("target") or scan_doc.get("target"),
        mode=(scan_doc.get("mode") or "").upper() or "DOMAIN",
        timestamp=scan_doc.get("completed_at") or scan_doc.get("created_at") or "",
        risk_score=risk.get("risk_score", 0),
        risk_severity=risk.get("severity", "—"),
        risk_reasons=risk.get("reasons") or [],
        risk_color=color,
        risk_bg=bg,
        ai_summary=ai_summary,
        kpi=kpi,
        domain=r.get("domain"),
        wayback=wb or None,
        top_suspicious=top_suspicious,
        github_samples=github_samples,
        critical_cves=critical_cves,
    )
    return HTML(string=html).write_pdf()
