import { useEffect, useState } from "react";
import { useParams, Link } from "react-router-dom";
import { toast } from "sonner";
import { ArrowLeft, FileText, Download, Globe, Server, Lock, Shield, Network, Camera, Search as SearchIcon, Cpu, Radar, FolderOpen, Zap, AlertTriangle, Database, ExternalLink, UserCheck, UserX, Users, Image as ImageIcon, Sparkles, FileDown, Archive, GitBranch, Mail, Plus, Copy, X } from "lucide-react";
import { getScan, reportUrl, execPdfUrl, fullPdfUrl, getLabels, setLabel as apiSetLabel, generateAiSummary, draftTakedown } from "../lib/api";
import ScanProgress from "../components/ScanProgress";
import SeverityBadge from "../components/SeverityBadge";

const Section = ({ icon: Icon, title, count, children, testId }) => (
  <section className="border border-border bg-card" data-testid={testId}>
    <header className="flex items-center justify-between border-b border-border px-4 py-2.5">
      <div className="flex items-center gap-2">
        <Icon className="h-3.5 w-3.5 text-cyan" strokeWidth={1.5} />
        <h2 className="font-mono text-xs uppercase tracking-widest">{title}</h2>
      </div>
      {count != null && (
        <span className="font-mono text-[10px] text-muted-foreground">{count} items</span>
      )}
    </header>
    <div className="p-4">{children}</div>
  </section>
);

// Inline TP / FP toggle — used in Dorking and Social sections
const LabelButtons = ({ url, section, current, onApply, testIdPrefix }) => {
  const tpActive = current === "TP";
  const fpActive = current === "FP";
  const base = "font-mono text-[10px] uppercase tracking-widest px-2 py-0.5 border transition-colors";
  return (
    <span className="inline-flex items-center gap-1" data-testid={`${testIdPrefix}-label-row`}>
      <button
        type="button"
        onClick={(e) => { e.preventDefault(); e.stopPropagation(); onApply(url, section, tpActive ? null : "TP"); }}
        data-testid={`${testIdPrefix}-tp`}
        className={`${base} ${tpActive ? "border-risk-low bg-risk-low/15 text-risk-low" : "border-border text-muted-foreground hover:border-risk-low hover:text-risk-low"}`}
        title={tpActive ? "Remove TP label" : "Mark as True Positive"}
      >TP</button>
      <button
        type="button"
        onClick={(e) => { e.preventDefault(); e.stopPropagation(); onApply(url, section, fpActive ? null : "FP"); }}
        data-testid={`${testIdPrefix}-fp`}
        className={`${base} ${fpActive ? "border-risk-critical bg-risk-critical/15 text-risk-critical" : "border-border text-muted-foreground hover:border-risk-critical hover:text-risk-critical"}`}
        title={fpActive ? "Remove FP label" : "Mark as False Positive"}
      >FP</button>
    </span>
  );
};

// Count labels in a given section
const countLabels = (labels, section) => {
  let tp = 0, fp = 0;
  Object.values(labels || {}).forEach(l => {
    if (l?.section !== section) return;
    if (l.label === "TP") tp++;
    else if (l.label === "FP") fp++;
  });
  return { tp, fp };
};

// Explain common RDAP status codes
const STATUS_EXPLAIN = {
  "clienttransferprohibited": "Registrar blocks transfers to another registrar (good lock).",
  "clientupdateprohibited": "Registrar blocks updates to domain info (good lock).",
  "clientdeleteprohibited": "Registrar blocks domain deletion (good lock).",
  "servertransferprohibited": "Registry blocks transfers (stronger lock).",
  "serverupdateprohibited": "Registry blocks updates.",
  "serverdeleteprohibited": "Registry blocks deletion.",
  "clienthold": "⚠ Registrar has put domain on hold — may not resolve.",
  "serverhold": "⚠ Registry hold — domain disabled in DNS.",
  "pendingdelete": "⚠ Domain in pending delete state.",
  "pendingtransfer": "Transfer in progress.",
  "ok": "Normal operational state.",
  "active": "Normal operational state.",
};

function StatusPill({ status }) {
  const key = status.toLowerCase().replace(/\s+/g, "");
  const bad = ["clienthold", "serverhold", "pendingdelete"].some(b => key.includes(b));
  const good = key.includes("prohibited");
  return (
    <span
      title={STATUS_EXPLAIN[key] || status}
      className={`inline-block font-mono text-[10px] px-2 py-0.5 mr-1 mb-1 border ${
        bad ? "border-risk-critical text-risk-critical" :
        good ? "border-risk-low/60 text-risk-low" :
        "border-border text-muted-foreground"
      }`}
    >
      {status}
    </span>
  );
}

const SEV_CLS = {
  CRITICAL: "border-risk-critical text-risk-critical",
  HIGH: "border-risk-high text-risk-high",
  MEDIUM: "border-risk-medium text-risk-medium",
  LOW: "border-risk-low text-risk-low",
  NONE: "border-muted-foreground text-muted-foreground",
};

const KV = ({ k, v, mono = true }) => (
  <div className="flex gap-3 py-1 text-sm">
    <span className="font-mono text-[10px] uppercase tracking-widest text-muted-foreground min-w-[120px] pt-0.5">{k}</span>
    <span className={`${mono ? "font-mono" : ""} text-foreground break-all`}>{v ?? <span className="text-muted-foreground">—</span>}</span>
  </div>
);

const Table = ({ cols, rows, keyFn }) => (
  <div className="overflow-x-auto">
    <table className="w-full font-mono text-xs">
      <thead>
        <tr className="border-b border-border">
          {cols.map((c) => (
            <th key={c.k} className="text-left py-2 px-2 font-medium text-cyan uppercase tracking-widest text-[10px]">{c.label}</th>
          ))}
        </tr>
      </thead>
      <tbody>
        {rows.length === 0 ? (
          <tr><td colSpan={cols.length} className="py-4 text-center text-muted-foreground">No data</td></tr>
        ) : rows.map((r, i) => (
          <tr key={keyFn ? keyFn(r, i) : i} className="border-b border-border/50 last:border-b-0">
            {cols.map((c) => (
              <td key={c.k} className="py-1.5 px-2 text-foreground">{c.render ? c.render(r) : (r[c.k] ?? "—")}</td>
            ))}
          </tr>
        ))}
      </tbody>
    </table>
  </div>
);

// Per-provider status strip shown at the top of Dorking / Social sections so
// users can see at a glance whether search engines rate-limited the scan.
function ProviderHealth({ health }) {
  if (!health || Object.keys(health).length === 0) return null;
  const STATUS = {
    ok:       { cls: "border-risk-low/60 text-risk-low",         dot: "bg-risk-low",       label: "ok" },
    degraded: { cls: "border-risk-medium/60 text-risk-medium",    dot: "bg-risk-medium",    label: "degraded" },
    blocked:  { cls: "border-risk-critical/60 text-risk-critical",dot: "bg-risk-critical",  label: "blocked" },
    unused:   { cls: "border-border text-muted-foreground",       dot: "bg-muted-foreground", label: "unused" },
  };
  const allBlocked = Object.values(health).every(
    v => v === "blocked" || v === "unused"
  ) && Object.values(health).some(v => v === "blocked");
  return (
    <div className="mb-4" data-testid="provider-health">
      <div className="flex flex-wrap items-center gap-2 mb-2">
        <span className="font-mono text-[10px] uppercase tracking-widest text-muted-foreground">search_providers:</span>
        {Object.entries(health).map(([name, status]) => {
          const s = STATUS[status] || STATUS.unused;
          return (
            <span key={name}
              data-testid={`provider-${name}`}
              className={`inline-flex items-center gap-1.5 font-mono text-[10px] uppercase tracking-widest px-2 py-0.5 border ${s.cls}`}>
              <span className={`h-1.5 w-1.5 rounded-full ${s.dot}`} />
              {name} · {s.label}
            </span>
          );
        })}
      </div>
      {allBlocked && (
        <div className="border border-risk-critical/40 bg-risk-critical/5 text-risk-critical font-mono text-xs px-3 py-2" data-testid="rate-limit-warning">
          <div className="flex items-start gap-2">
            <AlertTriangle className="h-3.5 w-3.5 flex-shrink-0 mt-0.5" strokeWidth={2} />
            <div>
              All search engines were rate-limited for this scan (common on datacenter / cloud IPs).
              Re-run from a residential/office IP for complete results.
            </div>
          </div>
        </div>
      )}
    </div>
  );
}


export default function Detail() {
  const { id } = useParams();
  const [scan, setScan] = useState(null);
  const [loading, setLoading] = useState(true);
  const [labels, setLabels] = useState({});   // { url: {label, section} }
  const [aiSummary, setAiSummary] = useState(null);
  const [aiBusy, setAiBusy] = useState(false);
  const [takedown, setTakedown] = useState(null);  // { to, subject, body } when open

  useEffect(() => {
    let alive = true;
    let interval;
    const fetch = async () => {
      try {
        const d = await getScan(id);
        if (!alive) return;
        setScan(d);
        if (d.ai_summary && d.ai_summary.text) setAiSummary(d.ai_summary);
        setLoading(false);
        if (d.status === "completed" || d.status === "failed") {
          clearInterval(interval);
        }
      } catch {
        toast.error("Failed to load scan");
        setLoading(false);
      }
    };
    fetch();
    interval = setInterval(fetch, 2000);
    // Load existing labels once
    getLabels(id).then(setLabels).catch(() => {});
    return () => { alive = false; clearInterval(interval); };
  }, [id]);

  const applyLabel = async (url, section, nextLabel) => {
    // optimistic update
    setLabels(prev => {
      const copy = { ...prev };
      if (nextLabel === null) delete copy[url];
      else copy[url] = { label: nextLabel, section };
      return copy;
    });
    try {
      await apiSetLabel(id, { url, section, label: nextLabel });
    } catch {
      toast.error("Failed to save label");
    }
  };

  const runAiSummary = async () => {
    setAiBusy(true);
    try {
      const s = await generateAiSummary(id);
      setAiSummary(s);
    } catch {
      toast.error("AI summary failed");
    } finally {
      setAiBusy(false);
    }
  };

  const openTakedown = async (brand, platform_id, url, handle, reasons) => {
    try {
      const d = await draftTakedown({ brand, platform_id, url, handle, reasons: reasons || [] });
      setTakedown({ ...d, platform_id, url });
    } catch {
      toast.error("Failed to draft takedown");
    }
  };

  const copyTakedown = () => {
    if (!takedown) return;
    const text = `To: ${takedown.to}\nSubject: ${takedown.subject}\n\n${takedown.body}`;
    navigator.clipboard.writeText(text);
    toast.success("Copied to clipboard");
  };

  if (loading) return <div className="max-w-7xl mx-auto p-8 font-mono text-muted-foreground">Loading…</div>;
  if (!scan) return <div className="max-w-7xl mx-auto p-8 font-mono text-risk-critical">Not found</div>;

  const r = scan.result || {};
  const isDone = scan.status === "completed";

  return (
    <div className="max-w-7xl mx-auto px-6 py-8" data-testid="scan-detail">
      <div className="flex items-center justify-between mb-6">
        <Link to="/scans" className="inline-flex items-center gap-2 font-mono text-xs uppercase tracking-widest text-muted-foreground hover:text-cyan" data-testid="back-link">
          <ArrowLeft className="h-3.5 w-3.5" /> history
        </Link>
        {isDone && (
          <div className="flex flex-wrap items-center gap-2">
            <button
              onClick={runAiSummary}
              disabled={aiBusy}
              data-testid="ai-summary-btn"
              className="inline-flex items-center gap-2 border border-cyan text-cyan hover:bg-cyan/10 font-mono text-xs uppercase tracking-widest px-4 py-2 disabled:opacity-50"
            >
              <Sparkles className="h-3.5 w-3.5" /> {aiBusy ? "Thinking…" : (aiSummary ? "Regen AI" : "AI Summary")}
            </button>
            <a
              href={execPdfUrl(id)}
              target="_blank"
              rel="noreferrer"
              data-testid="pdf-exec-btn"
              className="inline-flex items-center gap-2 border border-cyan text-cyan hover:bg-cyan/10 font-mono text-xs uppercase tracking-widest px-4 py-2"
            >
              <FileDown className="h-3.5 w-3.5" /> Exec PDF
            </a>
            <a
              href={fullPdfUrl(id)}
              target="_blank"
              rel="noreferrer"
              data-testid="pdf-full-btn"
              className="inline-flex items-center gap-2 border border-border text-muted-foreground hover:text-foreground hover:border-cyan font-mono text-xs uppercase tracking-widest px-4 py-2"
            >
              <FileDown className="h-3.5 w-3.5" /> Full PDF
            </a>
            <a
              href={reportUrl(id)}
              target="_blank"
              rel="noreferrer"
              data-testid="download-report-btn"
              className="inline-flex items-center gap-2 border border-border text-muted-foreground hover:text-foreground hover:border-cyan font-mono text-xs uppercase tracking-widest px-4 py-2"
            >
              <Download className="h-3.5 w-3.5" /> HTML
            </a>
          </div>
        )}
      </div>

      <div className="mb-4 font-mono text-xs text-cyan uppercase tracking-widest">target</div>
      <h1 className="text-3xl sm:text-4xl font-mono font-semibold mb-2 break-all" data-testid="target-heading">{scan.target}</h1>
      <div className="text-xs text-muted-foreground font-mono mb-8">
        scan_id={scan.id.slice(0, 8)}… · {new Date(scan.created_at).toLocaleString()}
      </div>

      <div className="mb-8">
        <ScanProgress status={scan} />
      </div>

      {/* AI Executive Summary */}
      {isDone && aiSummary && aiSummary.text && (
        <div className="mb-6 border border-cyan/40 bg-cyan/5 p-5" data-testid="ai-summary-panel">
          <div className="flex items-center gap-2 mb-2">
            <Sparkles className="h-3.5 w-3.5 text-cyan" />
            <span className="font-mono text-[10px] uppercase tracking-widest text-cyan">Executive Summary (AI)</span>
            {aiSummary.model && <span className="font-mono text-[10px] text-muted-foreground">· {aiSummary.model}</span>}
          </div>
          <div className="text-sm text-foreground whitespace-pre-wrap leading-relaxed" data-testid="ai-summary-text">{aiSummary.text}</div>
        </div>
      )}

      {/* New since last scan diff */}
      {isDone && scan.diff && scan.diff.previous_scan_id && (
        (scan.diff.new_social_urls?.length + scan.diff.new_dorking_urls?.length + scan.diff.new_image_urls?.length) > 0
      ) && (
        <div className="mb-6 border border-yellow-500/40 bg-yellow-500/5 p-4" data-testid="diff-panel">
          <div className="flex items-center gap-2 mb-2">
            <Plus className="h-3.5 w-3.5 text-yellow-500" />
            <span className="font-mono text-[10px] uppercase tracking-widest text-yellow-500">New Since Last Scan</span>
            <span className="font-mono text-[10px] text-muted-foreground">
              · vs {scan.diff.previous_scan_id?.slice(0, 8)}… on {scan.diff.previous_scan_at ? new Date(scan.diff.previous_scan_at).toLocaleDateString() : "—"}
            </span>
          </div>
          <div className="grid grid-cols-3 gap-3 font-mono text-xs">
            <div data-testid="diff-social"><span className="text-yellow-500 text-lg">{scan.diff.new_social_urls?.length || 0}</span> new social hits</div>
            <div data-testid="diff-dork"><span className="text-yellow-500 text-lg">{scan.diff.new_dorking_urls?.length || 0}</span> new dork hits</div>
            <div data-testid="diff-image"><span className="text-yellow-500 text-lg">{scan.diff.new_image_urls?.length || 0}</span> new images</div>
          </div>
          <div className="mt-2 text-[10px] font-mono text-muted-foreground">New items are marked with a yellow <span className="text-yellow-500 font-semibold">NEW</span> badge in each section.</div>
        </div>
      )}

      {isDone && r.risk && scan.mode !== "shodan_search" && scan.mode !== "dork" && (
        <div className="mb-8 border border-border bg-card p-6" data-testid="risk-summary">
          <div className="flex flex-wrap items-center justify-between gap-4 mb-4">
            <div>
              <div className="font-mono text-[10px] uppercase tracking-widest text-muted-foreground mb-1">risk_assessment</div>
              <div className="text-5xl font-mono font-semibold text-cyan" data-testid="risk-score">
                {r.risk.risk_score}<span className="text-muted-foreground text-2xl">/100</span>
              </div>
            </div>
            <SeverityBadge severity={r.risk.severity} testId="risk-severity" />
          </div>
          <div className="h-1 bg-secondary mb-4 overflow-hidden">
            <div className={`h-full ${
              r.risk.severity === "CRITICAL" ? "bg-risk-critical" :
              r.risk.severity === "HIGH" ? "bg-risk-high" :
              r.risk.severity === "MEDIUM" ? "bg-risk-medium" : "bg-risk-low"
            }`} style={{ width: `${r.risk.risk_score}%` }} />
          </div>
          {r.risk.reasons?.length > 0 && (
            <div className="space-y-1.5">
              {r.risk.reasons.map((rs, i) => (
                <div key={i} className="flex gap-2 font-mono text-xs border-l-2 border-yellow-500 pl-3 py-1 bg-yellow-500/5">
                  <span className="text-yellow-500">!</span><span>{rs}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {isDone && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          {r.shodan_search && (
            <div className="lg:col-span-2">
              <Section icon={Database} title={`Shodan Search Results (${r.shodan_search.hits?.length || 0} of ${r.shodan_search.total || 0})`} testId="sec-shodan-search">
                {r.shodan_search.error && (
                  <div className="text-xs text-risk-critical font-mono mb-3 border-l-2 border-risk-critical pl-3">
                    {r.shodan_search.error}
                  </div>
                )}
                <div className="mb-3 font-mono text-xs text-cyan border-l-2 border-cyan pl-3 break-all">{r.shodan_search.query}</div>
                <Table
                  cols={[
                    {k:"ip",label:"IP:Port", render:(x)=><span className="text-cyan">{x.ip}{x.port ? `:${x.port}` : ""}</span>},
                    {k:"product",label:"Product", render:(x)=>[x.product, x.version].filter(Boolean).join(" ") || "—"},
                    {k:"org",label:"Org"},
                    {k:"country_code",label:"CC"},
                    {k:"hostnames",label:"Hostnames", render:(x)=><span className="block truncate max-w-[220px]">{x.hostnames?.slice(0,2).join(", ") || "—"}</span>},
                    {k:"banner",label:"Banner", render:(x)=><span className="block truncate max-w-[280px] text-muted-foreground">{x.banner || "—"}</span>},
                  ]}
                  rows={r.shodan_search.hits || []}
                />
              </Section>
            </div>
          )}

          {r.cves?.length > 0 && (
            <div className="lg:col-span-2">
              <Section icon={AlertTriangle} title="Vulnerabilities (CVE / NVD)" count={r.cves.length} testId="sec-cves">
                <div className="space-y-3">
                  {r.cves
                    .slice()
                    .sort((a, b) => (b.cvss_score || 0) - (a.cvss_score || 0))
                    .map((c, i) => (
                    <div key={i} className="border border-border bg-background p-3" data-testid={`cve-${c.cve_id}`}>
                      <div className="flex items-start justify-between gap-3 mb-2 flex-wrap">
                        <a href={c.nvd_url} target="_blank" rel="noreferrer" className="font-mono text-sm text-cyan hover:underline flex items-center gap-1" data-testid={`cve-link-${c.cve_id}`}>
                          {c.cve_id} <ExternalLink className="h-3 w-3" />
                        </a>
                        <div className="flex items-center gap-2">
                          {c.cvss_score != null && (
                            <span className="font-mono text-xs text-muted-foreground">CVSS {c.cvss_score}</span>
                          )}
                          {c.severity && (
                            <span className={`inline-block font-mono text-[10px] px-2 py-0.5 border uppercase tracking-widest ${SEV_CLS[c.severity] || ""}`}>
                              {c.severity}
                            </span>
                          )}
                        </div>
                      </div>
                      {c.description && (
                        <p className="text-xs text-muted-foreground font-sans leading-relaxed">{c.description}</p>
                      )}
                      {c.vector && (
                        <div className="mt-2 font-mono text-[10px] text-muted-foreground break-all">{c.vector}</div>
                      )}
                      {c.published && (
                        <div className="mt-1 font-mono text-[10px] text-muted-foreground">Published {c.published.slice(0, 10)}</div>
                      )}
                    </div>
                  ))}
                </div>
              </Section>
            </div>
          )}

          {r.domain && scan.mode !== "shodan_search" && (
            <Section icon={Globe} title="Domain Intelligence" testId="sec-domain">
              <KV k="registrar" v={r.domain.registrar} />
              <KV k="registrant" v={r.domain.registrant} />
              <KV k="registered" v={r.domain.registration_date} />
              <KV k="expires" v={r.domain.expiry_date} />
              <KV k="dnssec" v={r.domain.dnssec ? "ENABLED" : "DISABLED"} />
              <KV k="abuse_email" v={r.domain.abuse_email} />
              {r.domain.statuses?.length > 0 && (
                <div className="pt-2 mt-2 border-t border-border">
                  <div className="font-mono text-[10px] uppercase tracking-widest text-muted-foreground mb-2">rdap_statuses</div>
                  <div className="flex flex-wrap">
                    {r.domain.statuses.map((s, i) => <StatusPill key={i} status={s} />)}
                  </div>
                </div>
              )}
            </Section>
          )}

          {r.dns_records && scan.mode !== "shodan_search" && (
            <Section icon={Network} title="DNS Records" testId="sec-dns">
              <KV k="A" v={r.dns_records.a?.join(", ")} />
              <KV k="AAAA" v={r.dns_records.aaaa?.join(", ")} />
              <KV k="NS" v={r.dns_records.ns?.join(", ")} />
              <KV k="MX" v={r.dns_records.mx?.map(m => `${m.priority} ${m.exchange}`).join(", ")} />
              <KV k="SPF" v={r.dns_records.spf} />
              <KV k="DMARC" v={r.dns_records.dmarc} />
            </Section>
          )}

          {(r.subdomains?.length > 0) && (
            <Section icon={Server} title="Subdomains" count={r.subdomains?.length} testId="sec-subs">
              <Table
                cols={[{k:"subdomain",label:"Subdomain"},{k:"source",label:"Source"}]}
                rows={(r.subdomains || []).slice(0, 100)}
              />
            </Section>
          )}

          {(r.live_hosts?.length > 0) && (
            <Section icon={Globe} title="Live Hosts" count={r.live_hosts?.length} testId="sec-live">
              <Table
                cols={[
                  {k:"host",label:"Host"},
                  {k:"status_code",label:"Status"},
                  {k:"server",label:"Server"},
                  {k:"title",label:"Title", render:(x)=><span className="block truncate max-w-[260px]">{x.title || "—"}</span>},
                ]}
                rows={r.live_hosts || []}
              />
            </Section>
          )}

          {(r.tls_certs?.length > 0) && (
            <Section icon={Lock} title="TLS Certificates" count={r.tls_certs?.length} testId="sec-tls">
              {(r.tls_certs || []).map((c, i) => (
                <div key={i} className="mb-3 pb-3 border-b border-border last:border-0 last:mb-0 last:pb-0">
                  <div className="font-mono text-sm text-cyan mb-2">{c.host}</div>
                  <KV k="issuer" v={c.issuer?.commonName || c.issuer?.organizationName} />
                  <KV k="not_after" v={c.not_after} />
                  <KV k="expired" v={c.expired ? "YES" : "NO"} />
                  <KV k="self_signed" v={c.self_signed ? "YES" : "NO"} />
                </div>
              ))}
            </Section>
          )}

          {(r.ips?.length > 0) && (
            <Section icon={Network} title="IP Intelligence" count={r.ips?.length} testId="sec-ips">
              <Table
                cols={[
                  {k:"ip",label:"IP"},
                  {k:"country",label:"CC"},
                  {k:"org",label:"Org",render:(x)=>x.org || x.asn || "—"},
                  {k:"reputation_score",label:"Rep"},
                  {k:"flagged",label:"Flag",render:(x)=>x.flagged ? <span className="text-risk-critical">⬤</span> : <span className="text-risk-low">○</span>},
                ]}
                rows={r.ips || []}
              />
            </Section>
          )}

          {(r.tech_fingerprints?.length > 0) && (
            <Section icon={Cpu} title="Tech Fingerprints" count={r.tech_fingerprints?.length} testId="sec-tech">
              {(r.tech_fingerprints || []).map((t, i) => (
                <div key={i} className="mb-3 pb-3 border-b border-border last:border-0 last:mb-0 last:pb-0">
                  <div className="font-mono text-sm text-cyan mb-2">{t.host}</div>
                  <KV k="server" v={t.server} />
                  <KV k="cms" v={t.cms} />
                  <KV k="cdn" v={t.cdn} />
                  <KV k="js_libs" v={t.js_libraries?.join(", ")} />
                  <KV k="frameworks" v={t.frameworks?.join(", ")} />
                  <KV k="favicon_hash" v={t.favicon_hash} />
                </div>
              ))}
            </Section>
          )}

          {(r.services?.length > 0) && (
            <Section icon={Radar} title="Open Ports / Services" count={r.services?.length} testId="sec-ports">
              <Table
                cols={[
                  {k:"host",label:"Host"},
                  {k:"port",label:"Port"},
                  {k:"service",label:"Service"},
                  {k:"banner",label:"Banner", render:(x)=><span className="block truncate max-w-[360px] text-muted-foreground">{x.banner || "—"}</span>},
                ]}
                rows={r.services || []}
              />
            </Section>
          )}

          {r.shodan?.length > 0 && (
            <Section icon={Zap} title="Shodan Intel" count={r.shodan.length} testId="sec-shodan">
              {r.shodan.map((h, i) => (
                <div key={i} className="mb-4 pb-4 border-b border-border last:border-0 last:mb-0 last:pb-0">
                  <div className="font-mono text-sm text-cyan mb-2">{h.ip}</div>
                  {!h.found ? (
                    <p className="text-xs text-muted-foreground font-mono">Not indexed by Shodan.</p>
                  ) : (
                    <>
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                        <div>
                          <KV k="country" v={h.country_name} />
                          <KV k="city" v={h.city} />
                          <KV k="org" v={h.org} />
                          <KV k="isp" v={h.isp} />
                          <KV k="asn" v={h.asn} />
                        </div>
                        <div>
                          <KV k="os" v={h.os} />
                          <KV k="last_update" v={h.last_update} />
                          <KV k="ports" v={h.ports?.join(", ")} />
                          <KV k="tags" v={h.tags?.join(", ")} />
                          <KV k="hostnames" v={h.hostnames?.slice(0,5).join(", ")} />
                        </div>
                      </div>
                      {h.vulns?.length > 0 && (
                        <div className="mt-3 pt-3 border-t border-border">
                          <div className="font-mono text-[10px] uppercase tracking-widest text-risk-critical mb-2">vulnerabilities ({h.vulns.length})</div>
                          <div className="flex flex-wrap gap-1">
                            {h.vulns.slice(0, 20).map((v, j) => (
                              <span key={j} className="font-mono text-[10px] px-2 py-0.5 border border-risk-critical/50 text-risk-critical">{v}</span>
                            ))}
                          </div>
                        </div>
                      )}
                      {h.services?.length > 0 && (
                        <div className="mt-3 pt-3 border-t border-border">
                          <div className="font-mono text-[10px] uppercase tracking-widest text-muted-foreground mb-2">services ({h.services.length})</div>
                          <Table
                            cols={[
                              {k:"port",label:"Port"},
                              {k:"product",label:"Product"},
                              {k:"version",label:"Ver"},
                              {k:"banner",label:"Banner", render:(x)=><span className="block truncate max-w-[300px] text-muted-foreground">{x.banner || "—"}</span>},
                            ]}
                            rows={h.services}
                          />
                        </div>
                      )}
                    </>
                  )}
                </div>
              ))}
            </Section>
          )}

          {r.directories?.length > 0 && (
            <Section icon={FolderOpen} title="Directory Enumeration" count={r.directories.reduce((a,d)=>a+d.entries.length,0)} testId="sec-dirs">
              {r.directories.map((d, i) => (
                <div key={i} className="mb-4 last:mb-0">
                  <div className="font-mono text-sm text-cyan mb-2">{d.host}</div>
                  <Table
                    cols={[
                      {k:"path",label:"Path"},
                      {k:"status_code",label:"Status", render:(x)=><span className={`${x.status_code < 300 ? "text-risk-low" : x.status_code < 400 ? "text-yellow-500" : x.status_code === 403 ? "text-risk-high" : "text-muted-foreground"}`}>{x.status_code}</span>},
                      {k:"content_type",label:"Type"},
                      {k:"content_length",label:"Size"},
                    ]}
                    rows={d.entries}
                  />
                </div>
              ))}
            </Section>
          )}

          {(r.passive_dns?.length > 0) && (
            <Section icon={Shield} title="Passive DNS" count={r.passive_dns?.length} testId="sec-pdns">
              <Table
                cols={[
                  {k:"hostname",label:"Hostname"},
                  {k:"ip",label:"IP"},
                  {k:"record_type",label:"Type"},
                  {k:"last_seen",label:"Last Seen"},
                ]}
                rows={(r.passive_dns || []).slice(0, 50)}
              />
            </Section>
          )}

          {(r.screenshots?.length > 0) && (
            <Section icon={Camera} title="Screenshots" count={r.screenshots?.length} testId="sec-ss">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                {r.screenshots.map((s, i) => (
                  <div key={i} className="border border-border">
                    <div className="px-3 py-2 border-b border-border font-mono text-xs text-cyan truncate">{s.host}</div>
                    {s.base64_data && (
                      <img src={`data:image/png;base64,${s.base64_data}`} alt={s.host} className="w-full block" />
                    )}
                  </div>
                ))}
              </div>
            </Section>
          )}

          {/* Archive.org / Wayback timeline */}
          {r.wayback && r.wayback.total_snapshots > 0 && (
            <Section icon={Archive} title="Archive.org Timeline" count={r.wayback.total_snapshots} testId="sec-wayback">
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3 mb-4">
                <div className="border border-border p-3">
                  <div className="font-mono text-[10px] text-muted-foreground uppercase tracking-widest">First archived</div>
                  <div className="font-mono text-sm text-cyan" data-testid="wb-first">{r.wayback.first_snapshot || "—"}</div>
                </div>
                <div className="border border-border p-3">
                  <div className="font-mono text-[10px] text-muted-foreground uppercase tracking-widest">Last archived</div>
                  <div className="font-mono text-sm text-cyan" data-testid="wb-last">{r.wayback.last_snapshot || "—"}</div>
                </div>
                <div className="border border-border p-3">
                  <div className="font-mono text-[10px] text-muted-foreground uppercase tracking-widest">Years observed</div>
                  <div className="font-mono text-sm text-cyan">{Object.keys(r.wayback.snapshots_by_year || {}).length}</div>
                </div>
              </div>
              {Object.keys(r.wayback.snapshots_by_year || {}).length > 0 && (
                <div className="mb-4">
                  <div className="font-mono text-[10px] text-muted-foreground uppercase tracking-widest mb-2">snapshots_by_year</div>
                  <div className="flex flex-wrap gap-1.5" data-testid="wb-year-bars">
                    {Object.entries(r.wayback.snapshots_by_year).map(([y, c]) => (
                      <span key={y} className="inline-flex items-center gap-1 px-2 py-1 border border-border bg-card font-mono text-[10px]">
                        <span className="text-cyan">{y}</span>
                        <span className="text-muted-foreground">×{c}</span>
                      </span>
                    ))}
                  </div>
                </div>
              )}
              {r.wayback.recent_snapshots?.length > 0 && (
                <div>
                  <div className="font-mono text-[10px] text-muted-foreground uppercase tracking-widest mb-2">recent_snapshots ({Math.min(r.wayback.recent_snapshots.length, 10)})</div>
                  <ul className="space-y-1">
                    {r.wayback.recent_snapshots.slice(0, 10).map((s, i) => (
                      <li key={i} className="font-mono text-xs">
                        <span className="text-muted-foreground">{s.display}</span>
                        <a href={s.archive_url} target="_blank" rel="noreferrer" className="ml-2 text-cyan hover:underline break-all">
                          {s.archive_url.length > 80 ? s.archive_url.slice(0, 80) + "…" : s.archive_url}
                        </a>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </Section>
          )}

          {/* GitHub Leak Dorking */}
          {r.github_leaks?.length > 0 && (() => {
            const totalHits = r.github_leaks.reduce((n, g) => n + (g.results?.length || 0), 0);
            const newUrls = new Set(scan.diff?.new_dorking_urls || []);
            return (
              <Section icon={GitBranch} title="GitHub Leak Dorking" count={totalHits} testId="sec-github">
                <div className="mb-3 font-mono text-[10px] text-muted-foreground">
                  Curated dorks hunting source-code leaks, secrets, and config files mentioning the target.
                </div>
                {r.github_leaks.map((g, i) => (
                  <div key={i} className="mb-4 last:mb-0">
                    <div className="font-mono text-xs text-cyan border-l-2 border-cyan pl-2 py-1 mb-2 break-all">{g.query}</div>
                    {g.results?.length ? (
                      <ul className="space-y-2 pl-4">
                        {g.results.slice(0, 5).map((e, j) => (
                          <li key={j} className="text-xs">
                            <div className="flex items-start justify-between gap-3">
                              <div className="min-w-0 flex-1">
                                <div className="text-foreground flex items-center gap-2">
                                  {e.title}
                                  {newUrls.has(e.url) && <span className="font-mono text-[9px] px-1.5 py-0.5 border border-yellow-500 text-yellow-500 bg-yellow-500/10">NEW</span>}
                                </div>
                                <a href={e.url} target="_blank" rel="noreferrer" className="font-mono text-cyan hover:underline break-all">{e.url}</a>
                              </div>
                              <LabelButtons
                                url={e.url}
                                section="dorking"
                                current={labels[e.url]?.label}
                                onApply={applyLabel}
                                testIdPrefix={`gh-${i}-${j}`}
                              />
                            </div>
                          </li>
                        ))}
                      </ul>
                    ) : <p className="text-xs text-muted-foreground font-mono pl-2">No results</p>}
                  </div>
                ))}
              </Section>
            );
          })()}

          {(r.dorking?.length > 0) && (() => {
            const { tp: dTp, fp: dFp } = countLabels(labels, "dorking");
            const newUrls = new Set(scan.diff?.new_dorking_urls || []);
            return (
              <Section icon={SearchIcon} title="Dorking" count={r.dorking?.length} testId="sec-dork">
                <ProviderHealth health={r.provider_health} />
                <div className="mb-3 flex items-center gap-3 font-mono text-[10px] uppercase tracking-widest" data-testid="dork-label-summary">
                  <span className="text-risk-low">TP: {dTp}</span>
                  <span className="text-risk-critical">FP: {dFp}</span>
                  <span className="text-muted-foreground">Click TP / FP on any row to triage findings.</span>
                </div>
                {r.dorking.map((d, i) => (
                  <div key={i} className="mb-4 last:mb-0">
                    <div className="font-mono text-xs text-cyan border-l-2 border-cyan pl-2 py-1 mb-2 break-all">{d.query}</div>
                    {d.results?.length ? (
                      <ul className="space-y-2 pl-4">
                        {d.results.slice(0, 5).map((e, j) => (
                          <li key={j} className="text-xs">
                            <div className="flex items-start justify-between gap-3">
                              <div className="min-w-0 flex-1">
                                <div className="text-foreground flex items-center gap-2">
                                  {e.title}
                                  {newUrls.has(e.url) && <span className="font-mono text-[9px] px-1.5 py-0.5 border border-yellow-500 text-yellow-500 bg-yellow-500/10">NEW</span>}
                                </div>
                                <a href={e.url} target="_blank" rel="noreferrer" className="font-mono text-cyan hover:underline break-all">{e.url}</a>
                              </div>
                              <LabelButtons
                                url={e.url}
                                section="dorking"
                                current={labels[e.url]?.label}
                                onApply={applyLabel}
                                testIdPrefix={`dork-${i}-${j}`}
                              />
                            </div>
                          </li>
                        ))}
                      </ul>
                    ) : <p className="text-xs text-muted-foreground font-mono pl-2">No results (possibly rate-limited)</p>}
                  </div>
                ))}
              </Section>
            );
          })()}

          {r.social_monitor && (
            <Section icon={UserCheck} title="Social Brand Monitor" count={r.social_monitor.total_hits} testId="sec-social">
              <ProviderHealth health={r.provider_health} />
              <div className="mb-4 grid grid-cols-2 md:grid-cols-4 gap-3">
                <div className="border border-border p-3">
                  <div className="font-mono text-[10px] text-muted-foreground uppercase tracking-widest">Brand</div>
                  <div className="font-mono text-sm text-cyan truncate" data-testid="sm-brand">{r.social_monitor.brand}</div>
                </div>
                <div className="border border-border p-3">
                  <div className="font-mono text-[10px] text-muted-foreground uppercase tracking-widest">Total Hits</div>
                  <div className="font-mono text-lg">{r.social_monitor.total_hits}</div>
                </div>
                <div className="border border-risk-critical/40 p-3">
                  <div className="font-mono text-[10px] text-risk-critical uppercase tracking-widest">Suspicious</div>
                  <div className="font-mono text-lg text-risk-critical" data-testid="sm-suspicious">{r.social_monitor.total_suspicious}</div>
                </div>
                <div className="border border-risk-low/40 p-3">
                  <div className="font-mono text-[10px] text-risk-low uppercase tracking-widest">Official</div>
                  <div className="font-mono text-lg text-risk-low">{r.social_monitor.total_official}</div>
                </div>
              </div>

              {r.social_monitor.known_handles?.length > 0 && (
                <div className="mb-4 text-xs font-mono text-muted-foreground">
                  Known handles: {r.social_monitor.known_handles.map((h, i) => (
                    <span key={i} className="ml-1 px-2 py-0.5 border border-risk-low/40 text-risk-low inline-block">{h}</span>
                  ))}
                </div>
              )}

              {r.social_monitor.total_hits === 0 && (
                <div className="border border-yellow-500/30 bg-yellow-500/5 text-yellow-500 font-mono text-xs px-4 py-3 mb-4" data-testid="sm-empty">
                  No hits returned. Search engines (DDG / Bing / Mojeek) often rate-limit datacenter IPs —
                  this scan will return richer results when run from a home/office IP.
                </div>
              )}

              {r.social_monitor.total_hits > 0 && (() => {
                const flat = r.social_monitor.platforms.flatMap(p =>
                  (p.hits || []).map(h => ({ ...h, _platform_label: p.platform_label }))
                );
                const { tp: sTp, fp: sFp } = countLabels(labels, "social");
                const newSocial = new Set(scan.diff?.new_social_urls || []);
                return (
                  <div className="mb-5 border border-cyan/30" data-testid="sm-flat-table">
                    <div className="px-3 py-2 border-b border-cyan/30 bg-cyan/5 flex items-center justify-between gap-3 flex-wrap">
                      <span className="font-mono text-[10px] uppercase tracking-widest text-cyan">accounts · posts · mentions</span>
                      <div className="flex items-center gap-3 font-mono text-[10px] uppercase tracking-widest" data-testid="sm-label-summary">
                        <span className="text-risk-low">TP: {sTp}</span>
                        <span className="text-risk-critical">FP: {sFp}</span>
                        <span className="text-muted-foreground">{flat.length} rows</span>
                      </div>
                    </div>
                    <div className="max-h-[480px] overflow-auto">
                      <table className="w-full font-mono text-xs">
                        <thead className="sticky top-0 bg-card border-b border-border">
                          <tr className="text-[10px] uppercase tracking-widest text-muted-foreground">
                            <th className="text-left px-3 py-2">AccountName</th>
                            <th className="text-left px-3 py-2">Source</th>
                            <th className="text-left px-3 py-2">Link</th>
                            <th className="text-left px-3 py-2 w-[110px]">Triage</th>
                            <th className="text-left px-3 py-2 w-[100px]">Action</th>
                          </tr>
                        </thead>
                        <tbody>
                          {flat.map((h, i) => (
                            <tr key={i} className="border-b border-border/50 hover:bg-muted/10" data-testid={`sm-row-${i}`}>
                              <td className="px-3 py-2 text-foreground">
                                {h.handle ? (
                                  <span className="text-cyan">@{h.handle}</span>
                                ) : (
                                  <span className="text-muted-foreground italic">—</span>
                                )}
                                {h.classification === "SUSPICIOUS" && (
                                  <span className="ml-2 font-mono text-[9px] text-risk-critical">● susp</span>
                                )}
                                {h.classification === "OFFICIAL" && (
                                  <span className="ml-2 font-mono text-[9px] text-risk-low">● off</span>
                                )}
                                {newSocial.has(h.url) && (
                                  <span className="ml-2 font-mono text-[9px] px-1 py-0.5 border border-yellow-500 text-yellow-500 bg-yellow-500/10">NEW</span>
                                )}
                              </td>
                              <td className="px-3 py-2 text-muted-foreground">{h._platform_label}</td>
                              <td className="px-3 py-2">
                                <a href={h.url} target="_blank" rel="noreferrer" className="text-cyan hover:underline break-all inline-flex items-center gap-1">
                                  {h.url.length > 60 ? h.url.slice(0, 60) + "…" : h.url}
                                  <ExternalLink className="h-2.5 w-2.5 flex-shrink-0" />
                                </a>
                              </td>
                              <td className="px-3 py-2">
                                <LabelButtons
                                  url={h.url}
                                  section="social"
                                  current={labels[h.url]?.label}
                                  onApply={applyLabel}
                                  testIdPrefix={`sm-${i}`}
                                />
                              </td>
                              <td className="px-3 py-2">
                                <button
                                  type="button"
                                  onClick={() => openTakedown(r.social_monitor.brand, h.platform_id, h.url, h.handle, h.reasons)}
                                  data-testid={`sm-takedown-${i}`}
                                  className="font-mono text-[10px] uppercase tracking-widest px-2 py-0.5 border border-border text-muted-foreground hover:border-risk-critical hover:text-risk-critical transition-colors inline-flex items-center gap-1"
                                  title="Draft DMCA / takedown email"
                                >
                                  <Mail className="h-2.5 w-2.5" /> Takedown
                                </button>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                );
              })()}

              <div className="space-y-4">
                {r.social_monitor.platforms.map((p) => (
                  <div key={p.platform_id} className="border border-border" data-testid={`sm-p-${p.platform_id}`}>
                    <div className="flex items-center justify-between px-3 py-2 border-b border-border">
                      <div className="flex items-center gap-2">
                        <Users className="h-3.5 w-3.5 text-cyan" strokeWidth={1.5} />
                        <span className="font-mono text-xs uppercase tracking-widest">{p.platform_label}</span>
                      </div>
                      <div className="flex items-center gap-2 font-mono text-[10px]">
                        <span className="text-muted-foreground">{p.total} hits</span>
                        {p.suspicious_count > 0 && (
                          <span className="text-risk-critical">● {p.suspicious_count} susp</span>
                        )}
                        {p.official_count > 0 && (
                          <span className="text-risk-low">● {p.official_count} off</span>
                        )}
                      </div>
                    </div>
                    {p.hits?.length ? (
                      <ul className="divide-y divide-border">
                        {p.hits.slice(0, 8).map((h, j) => {
                          const cls = h.classification;
                          const clsCls =
                            cls === "SUSPICIOUS" ? "border-risk-critical text-risk-critical" :
                            cls === "OFFICIAL" ? "border-risk-low text-risk-low" :
                            "border-border text-muted-foreground";
                          return (
                            <li key={j} className="px-3 py-2 text-xs">
                              <div className="flex items-center gap-2 mb-1 flex-wrap">
                                <span className={`inline-block font-mono text-[10px] px-2 py-0.5 border ${clsCls}`}>
                                  {cls === "SUSPICIOUS" && <UserX className="inline h-3 w-3 mr-1" strokeWidth={2} />}
                                  {cls === "OFFICIAL" && <UserCheck className="inline h-3 w-3 mr-1" strokeWidth={2} />}
                                  {cls}
                                </span>
                                {h.suspicion_score > 0 && (
                                  <span className="font-mono text-[10px] text-muted-foreground">score={h.suspicion_score}</span>
                                )}
                                {h.handle && (
                                  <span className="font-mono text-[10px] text-cyan">@{h.handle}</span>
                                )}
                              </div>
                              <div className="text-foreground mb-0.5">{h.title}</div>
                              <a href={h.url} target="_blank" rel="noreferrer" className="font-mono text-cyan hover:underline break-all text-[11px]">
                                {h.url}
                              </a>
                              {h.reasons?.length > 0 && (
                                <div className="font-mono text-[10px] text-muted-foreground mt-1">
                                  {h.reasons.join(" · ")}
                                </div>
                              )}
                            </li>
                          );
                        })}
                      </ul>
                    ) : (
                      <p className="text-[11px] text-muted-foreground font-mono px-3 py-2">No hits for this platform</p>
                    )}
                  </div>
                ))}
              </div>
            </Section>
          )}

          {r.image_search && (
            <Section icon={ImageIcon} title="Brand Impersonation Images" count={r.image_search.total} testId="sec-images">
              <div className="mb-4 grid grid-cols-2 md:grid-cols-3 gap-3">
                <div className="border border-border p-3">
                  <div className="font-mono text-[10px] text-muted-foreground uppercase tracking-widest">Brand</div>
                  <div className="font-mono text-sm text-cyan truncate" data-testid="img-brand">{r.image_search.brand}</div>
                </div>
                <div className="border border-border p-3">
                  <div className="font-mono text-[10px] text-muted-foreground uppercase tracking-widest">Queries Run</div>
                  <div className="font-mono text-lg">{r.image_search.queries?.length || 0}</div>
                </div>
                <div className="border border-border p-3">
                  <div className="font-mono text-[10px] text-muted-foreground uppercase tracking-widest">Images Found</div>
                  <div className="font-mono text-lg text-cyan" data-testid="img-total">{r.image_search.total}</div>
                </div>
              </div>

              {r.image_search.error && (
                <div className="mb-3 border border-yellow-500/30 bg-yellow-500/5 px-3 py-2 font-mono text-[11px] text-yellow-500" data-testid="img-error">
                  {r.image_search.error}
                </div>
              )}

              {r.image_search.total === 0 && !r.image_search.error && (
                <p className="text-xs text-muted-foreground font-mono" data-testid="img-empty">No images found for this brand.</p>
              )}

              {r.image_search.hits?.length > 0 && (
                <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-4 lg:grid-cols-6 gap-3" data-testid="img-grid">
                  {r.image_search.hits.slice(0, 60).map((h, i) => (
                    <a
                      key={i}
                      href={h.source_url}
                      target="_blank"
                      rel="noreferrer"
                      className="group border border-border bg-background hover:border-cyan transition-colors block"
                      data-testid={`img-hit-${i}`}
                      title={h.title || h.source_url}
                    >
                      <div className="aspect-square overflow-hidden bg-muted/20">
                        <img
                          src={h.thumbnail}
                          alt={h.title || "image hit"}
                          loading="lazy"
                          className="w-full h-full object-cover group-hover:scale-105 transition-transform duration-200"
                          onError={(e) => { e.currentTarget.style.opacity = "0.25"; }}
                        />
                      </div>
                      <div className="px-2 py-1.5 border-t border-border">
                        <div className="font-mono text-[10px] text-cyan truncate">{h.source_name || new URL(h.source_url).hostname}</div>
                        {h.title && <div className="font-mono text-[9px] text-muted-foreground truncate">{h.title}</div>}
                      </div>
                    </a>
                  ))}
                </div>
              )}
            </Section>
          )}
        </div>
      )}
    </div>
  );
}
