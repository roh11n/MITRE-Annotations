import React, { useState, useEffect, useCallback } from 'react';
import { useParams, Link } from 'react-router-dom';
import { useAuth } from '@/contexts/AuthContext';
import { Prism as SyntaxHighlighter } from 'react-syntax-highlighter';
import { vscDarkPlus } from 'react-syntax-highlighter/dist/esm/styles/prism';
import {
  ArrowLeft, Download, Copy, Check, Loader2, Shield,
  AlertTriangle, Target, Brain, Tag, Zap, Sparkles,
  ChevronDown, ChevronRight, Code, Info, Mail, Send
} from 'lucide-react';

const TACTIC_COLORS = {
  "Execution": "#FF3B30", "Persistence": "#FF9500", "Defense Evasion": "#FFCC00",
  "Credential Access": "#AF52DE", "Discovery": "#5AC8FA", "Lateral Movement": "#007AFF",
  "Command and Control": "#5856D6", "Impact": "#FF2D55", "Initial Access": "#FF6482",
  "Exfiltration": "#30D158", "Privilege Escalation": "#BF5AF2",
};

const PLATFORM_LABELS = {
  sigma: 'Sigma', kql: 'KQL / MDE', crowdstrike: 'CrowdStrike LogScale', sentinelone: 'SentinelOne PQ',
  google_secops: 'Google SecOps', paloalto_xql: 'Palo Alto XQL',
};

const MITRE_NAMES = {
  "T1059.001": ["PowerShell"], "T1059.003": ["Windows Command Shell"], "T1059.005": ["Visual Basic"],
  "T1047": ["WMI"], "T1053.005": ["Scheduled Task"], "T1547.001": ["Registry Run Keys"],
  "T1543.003": ["Windows Service"], "T1136": ["Create Account"], "T1548.002": ["Bypass UAC"],
  "T1055": ["Process Injection"], "T1218": ["Signed Binary Proxy"], "T1562.001": ["Disable Security Tools"],
  "T1027": ["Obfuscation"], "T1003.001": ["LSASS Memory"], "T1003.003": ["NTDS"],
  "T1082": ["System Info Discovery"], "T1018": ["Remote System Discovery"], "T1016": ["Network Config Discovery"],
  "T1021.002": ["SMB Admin Shares"], "T1021.001": ["RDP"], "T1021.006": ["WinRM"],
  "T1105": ["Ingress Tool Transfer"], "T1071.001": ["Web Protocols C2"], "T1041": ["Exfiltration Over C2"],
  "T1486": ["Data Encrypted for Impact"], "T1490": ["Inhibit System Recovery"], "T1489": ["Service Stop"],
  "T1566.001": ["Spearphishing Attachment"], "T1190": ["Exploit Public-Facing App"],
};

function CopyBtn({ text }) {
  const [copied, setCopied] = useState(false);
  const copy = () => { navigator.clipboard.writeText(text); setCopied(true); setTimeout(() => setCopied(false), 2000); };
  return <button onClick={copy} className="text-[#71717A] hover:text-white transition-colors p-1" data-testid="copy-button">{copied ? <Check size={14} className="text-[#32D74B]" /> : <Copy size={14} />}</button>;
}

function HypothesisCard({ h, onValidate, validating, bulkValidating }) {
  const [expanded, setExpanded] = useState(false);
  const [activeQueryTab, setActiveQueryTab] = useState(null);
  const c = TACTIC_COLORS[h.tactic] || '#007AFF';
  const queryPlatforms = Object.keys(h.queries || {});

  useEffect(() => {
    if (queryPlatforms.length > 0 && !activeQueryTab) setActiveQueryTab(queryPlatforms[0]);
  }, [queryPlatforms, activeQueryTab]);

  return (
    <div data-testid={`hypothesis-${h.id}`} className="bg-[#111111] border border-[#27272A] rounded-sm hover:border-[#3F3F46] transition-colors">
      <div className="p-4">
        <div className="flex items-start justify-between gap-4 mb-2">
          <div className="flex-1 min-w-0">
            <h4 className="font-outfit text-sm font-medium text-white mb-1.5">{h.title}</h4>
            <div className="flex items-center gap-2 flex-wrap">
              {(h.technique_ids || [h.technique_id]).map(tid => <span key={tid} className="font-mono text-[10px] text-[#00F0FF]">{tid}</span>)}
              <span className="px-2 py-0.5 rounded-sm text-[10px] font-mono uppercase tracking-wider border" style={{ color: c, borderColor: `${c}33`, backgroundColor: `${c}11` }}>{h.tactic}</span>
              <span className={`px-2 py-0.5 rounded-sm text-[10px] font-mono uppercase tracking-wider border ${h.confidence === 'High' ? 'text-[#32D74B] border-[#32D74B]/20 bg-[#32D74B]/10' : h.confidence === 'Medium' ? 'text-[#FFCC00] border-[#FFCC00]/20 bg-[#FFCC00]/10' : 'text-[#FF3B30] border-[#FF3B30]/20 bg-[#FF3B30]/10'}`}>{h.confidence} {h.confidence_score?.toFixed(2)}</span>
            </div>
          </div>
          {!h.llm_validation ? (
            <button onClick={() => onValidate(h.id)} disabled={validating === h.id || bulkValidating} data-testid={`validate-${h.id}`}
              className="bg-[#007AFF] text-white px-3 py-1 rounded-sm text-xs font-ibm hover:bg-[#0066D6] disabled:opacity-50 flex items-center gap-1.5 whitespace-nowrap">
              {validating === h.id ? <Loader2 size={12} className="animate-spin" /> : <Brain size={12} />} Validate
            </button>
          ) : (
            <span className={`text-[10px] font-mono px-2 py-0.5 rounded-sm border ${h.llm_validation.score >= 0.7 ? 'text-[#32D74B] border-[#32D74B]/20 bg-[#32D74B]/10' : h.llm_validation.score >= 0.4 ? 'text-[#FFCC00] border-[#FFCC00]/20 bg-[#FFCC00]/10' : 'text-[#FF3B30] border-[#FF3B30]/20 bg-[#FF3B30]/10'}`}>
              LLM: {h.llm_validation.score?.toFixed(2)}
            </span>
          )}
        </div>

        <p className="text-sm text-[#A1A1AA] font-ibm leading-relaxed mb-2">{h.text}</p>

        {h.why_it_matters && (
          <div className="flex items-start gap-2 bg-[#0A0A0A] border border-[#18181B] px-3 py-2 rounded-sm mb-2">
            <Info size={12} className="text-[#FFCC00] mt-0.5 flex-shrink-0" />
            <p className="text-xs text-[#A1A1AA] font-ibm leading-relaxed">{h.why_it_matters}</p>
          </div>
        )}

        {(h.tags || []).length > 0 && (
          <div className="flex flex-wrap gap-1 mb-2">
            {h.tags.map((t, i) => <span key={i} className="bg-[#007AFF]/10 border border-[#007AFF]/20 text-[#007AFF] px-1.5 py-0.5 rounded-sm text-[9px] font-mono">{t}</span>)}
          </div>
        )}

        {h.llm_validation?.feedback && (
          <p className="text-xs text-[#71717A] font-ibm bg-[#0A0A0A] px-3 py-2 rounded-sm border border-[#18181B] mb-2">LLM: {h.llm_validation.feedback}</p>
        )}

        {queryPlatforms.length > 0 && (
          <button onClick={() => setExpanded(!expanded)} data-testid={`toggle-queries-${h.id}`}
            className="flex items-center gap-1.5 text-xs font-mono text-[#007AFF] hover:text-white transition-colors mt-1">
            {expanded ? <ChevronDown size={12} /> : <ChevronRight size={12} />}
            <Code size={12} />
            {queryPlatforms.length} Detection Queries
          </button>
        )}
      </div>

      {expanded && queryPlatforms.length > 0 && (
        <div className="border-t border-[#18181B]">
          <div className="flex border-b border-[#18181B]">
            {queryPlatforms.map(p => (
              <button key={p} onClick={() => setActiveQueryTab(p)}
                className={`px-3 py-1.5 text-[10px] font-mono uppercase tracking-wider transition-colors border-b-2 -mb-px ${activeQueryTab === p ? 'border-[#007AFF] text-white bg-[#0A0A0A]' : 'border-transparent text-[#71717A] hover:text-[#A1A1AA]'}`}>
                {PLATFORM_LABELS[p] || p}
              </button>
            ))}
          </div>
          {activeQueryTab && h.queries[activeQueryTab] && (
            <div className="relative">
              <div className="absolute right-2 top-2 z-10"><CopyBtn text={h.queries[activeQueryTab]} /></div>
              <SyntaxHighlighter language="sql" style={vscDarkPlus}
                customStyle={{ margin: 0, padding: '12px 16px', paddingRight: '40px', fontSize: '11px', background: '#0A0A0A', lineHeight: '1.6', maxHeight: '300px', overflow: 'auto' }} wrapLongLines>
                {h.queries[activeQueryTab]}
              </SyntaxHighlighter>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export default function AnalysisView() {
  const { id } = useParams();
  const { api } = useAuth();
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [activeTab, setActiveTab] = useState('hypotheses');
  const [validating, setValidating] = useState(null);
  const [bulkValidating, setBulkValidating] = useState(false);
  const [emailModal, setEmailModal] = useState(false);
  const [emailAddr, setEmailAddr] = useState('');
  const [emailSending, setEmailSending] = useState(false);
  const [emailStatus, setEmailStatus] = useState(null);

  const load = useCallback(async () => {
    try { const { data: d } = await api.get(`/analysis/${id}`); setData(d); } catch {}
    setLoading(false);
  }, [api, id]);
  useEffect(() => { load(); }, [load]);

  const validateHyp = async (hypId) => {
    setValidating(hypId);
    try {
      const { data: v } = await api.post(`/analysis/${id}/validate/${hypId}`, { provider: 'openai' });
      setData(prev => ({ ...prev, hypotheses: prev.hypotheses.map(h => h.id === hypId ? { ...h, llm_validation: v } : h) }));
    } catch {}
    setValidating(null);
  };

  const validateAll = async () => {
    setBulkValidating(true);
    try {
      const { data: result } = await api.post(`/analysis/${id}/validate-all`, { provider: 'openai' });
      if (result?.results) {
        setData(prev => ({ ...prev, hypotheses: prev.hypotheses.map(h => { const r = result.results.find(r => r.id === h.id); return r?.validation ? { ...h, llm_validation: r.validation } : h; }) }));
      }
    } catch {}
    setBulkValidating(false);
  };

  const handleExport = async (fmt) => {
    try {
      const resp = await api.get(`/export/${id}/${fmt}`, { responseType: 'blob' });
      const url = window.URL.createObjectURL(new Blob([resp.data]));
      const a = document.createElement('a'); a.href = url; a.download = `th_agent_${id.slice(0, 8)}.${fmt === 'excel' ? 'xlsx' : 'csv'}`; a.click();
    } catch {}
  };

  const handleEmail = async () => {
    if (!emailAddr.trim()) return;
    setEmailSending(true);
    setEmailStatus(null);
    try {
      await api.post(`/analysis/${id}/email`, { recipient_email: emailAddr.trim(), analysis_id: id });
      setEmailStatus('sent');
      setTimeout(() => { setEmailModal(false); setEmailStatus(null); setEmailAddr(''); }, 2000);
    } catch (e) {
      setEmailStatus(e.response?.data?.detail || 'Failed to send email');
    }
    setEmailSending(false);
  };

  const handleDownloadReport = async () => {
    try {
      const resp = await api.get(`/analysis/${id}/report-html`, { responseType: 'blob' });
      const url = window.URL.createObjectURL(new Blob([resp.data]));
      const a = document.createElement('a'); a.href = url; a.download = `th_agent_report_${id.slice(0, 8)}.html`; a.click();
      window.URL.revokeObjectURL(url);
    } catch {}
  };

  if (loading) return <div className="flex items-center justify-center h-64"><Loader2 className="animate-spin text-[#007AFF]" size={24} /></div>;
  if (!data) return <div className="text-[#FF3B30] font-ibm">Analysis not found</div>;

  const nlp = data.nlp_results || {};
  const tabs = [
    { key: 'hypotheses', label: `Hypotheses (${data.hypotheses?.length || 0})`, icon: Brain },
    { key: 'overview', label: 'NLP Overview', icon: Target },
    { key: 'iocs', label: 'IOCs', icon: AlertTriangle },
  ];

  return (
    <div data-testid="analysis-view">
      <div className="flex items-center gap-4 mb-6">
        <Link to="/app/history" className="text-[#71717A] hover:text-white"><ArrowLeft size={18} /></Link>
        <div className="flex-1 min-w-0">
          <div className="flex items-center gap-2">
            <h1 className="font-outfit text-xl font-semibold text-white truncate">{data.title}</h1>
            {data.generation_source === 'llm' && <span className="flex items-center gap-1 bg-[#32D74B]/10 border border-[#32D74B]/20 text-[#32D74B] px-2 py-0.5 rounded-sm text-[9px] font-mono"><Sparkles size={10} /> {data.generation_model || 'LLM'}</span>}
          </div>
          <p className="text-xs text-[#71717A] font-mono mt-0.5">{data.source_type} | {new Date(data.created_at).toLocaleString()}</p>
        </div>
        <div className="flex gap-2">
          <button data-testid="email-report" onClick={() => setEmailModal(true)} className="bg-transparent border border-[#27272A] text-white px-3 py-1.5 rounded-sm text-xs font-ibm hover:bg-[#161616] flex items-center gap-1.5"><Mail size={12} /> Email</button>
          <button data-testid="export-excel" onClick={() => handleExport('excel')} className="bg-transparent border border-[#27272A] text-white px-3 py-1.5 rounded-sm text-xs font-ibm hover:bg-[#161616] flex items-center gap-1.5"><Download size={12} /> Excel</button>
          <button data-testid="export-csv" onClick={() => handleExport('csv')} className="bg-transparent border border-[#27272A] text-white px-3 py-1.5 rounded-sm text-xs font-ibm hover:bg-[#161616] flex items-center gap-1.5"><Download size={12} /> CSV</button>
        </div>
      </div>

      {emailModal && (
        <div className="fixed inset-0 bg-black/60 flex items-center justify-center z-50" onClick={() => setEmailModal(false)}>
          <div className="bg-[#111111] border border-[#27272A] rounded-sm p-6 w-full max-w-md" onClick={e => e.stopPropagation()}>
            <h3 className="font-outfit text-base font-medium text-white mb-1">Share Report</h3>
            <p className="text-xs text-[#71717A] font-ibm mb-4">Send or download the full hunt report with hypotheses, tactics, techniques, queries, and detection reasoning</p>
            
            <div className="mb-4">
              <button data-testid="download-report-html" onClick={handleDownloadReport}
                className="w-full bg-[#161616] border border-[#27272A] text-white px-4 py-2.5 rounded-sm text-sm font-ibm hover:bg-[#1a1a1a] transition-colors flex items-center justify-center gap-2 mb-3">
                <Download size={14} /> Download HTML Report
              </button>
              <p className="text-[10px] text-[#71717A] font-ibm text-center">Open in browser or attach to any email client</p>
            </div>

            <div className="border-t border-[#27272A] pt-4 mt-4">
              <label className="text-xs text-[#A1A1AA] font-ibm mb-2 block">Or send directly via email</label>
              <input data-testid="email-input" type="email" value={emailAddr} onChange={e => setEmailAddr(e.target.value)}
                placeholder="recipient@example.com" className="w-full bg-[#050505] border border-[#27272A] text-white px-3 py-2.5 rounded-sm font-mono text-sm focus:border-[#007AFF] outline-none mb-3"
                onKeyDown={e => { if (e.key === 'Enter') handleEmail(); }}
              />
              {emailStatus === 'sent' && <p className="text-[#32D74B] text-xs font-ibm mb-3 flex items-center gap-1"><Check size={12} /> Report sent successfully!</p>}
              {emailStatus && emailStatus !== 'sent' && <p className="text-[#FF3B30] text-xs font-ibm mb-3">{emailStatus}</p>}
              <div className="flex gap-2 justify-end">
                <button onClick={() => setEmailModal(false)} className="text-[#71717A] px-3 py-1.5 text-xs font-ibm hover:text-white">Cancel</button>
                <button data-testid="send-email-button" onClick={handleEmail} disabled={emailSending || !emailAddr.trim()}
                  className="bg-[#007AFF] text-white px-4 py-1.5 rounded-sm text-xs font-ibm hover:bg-[#0066D6] disabled:opacity-50 flex items-center gap-1.5">
                  {emailSending ? <Loader2 size={12} className="animate-spin" /> : <Send size={12} />}
                  {emailSending ? 'Sending...' : 'Send Email'}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      <div className="flex gap-1 mb-6 border-b border-[#27272A] pb-px">
        {tabs.map(t => (
          <button key={t.key} onClick={() => setActiveTab(t.key)} data-testid={`tab-${t.key}`}
            className={`flex items-center gap-1.5 px-3 py-2 text-sm font-ibm transition-colors border-b-2 -mb-px ${activeTab === t.key ? 'border-[#007AFF] text-white' : 'border-transparent text-[#71717A] hover:text-[#A1A1AA]'}`}>
            <t.icon size={14} /> {t.label}
          </button>
        ))}
      </div>

      {activeTab === 'hypotheses' && (
        <div className="space-y-3">
          {(() => {
            const unvalidated = (data.hypotheses || []).filter(h => !h.llm_validation);
            return unvalidated.length > 0 && (
              <div className="flex items-center justify-between bg-[#111111] border border-[#27272A] px-4 py-3 rounded-sm mb-1">
                <span className="text-sm text-white font-ibm">{unvalidated.length} unvalidated</span>
                <button data-testid="validate-all-button" onClick={validateAll} disabled={bulkValidating}
                  className="bg-[#007AFF] text-white px-4 py-1.5 rounded-sm text-xs font-ibm hover:bg-[#0066D6] disabled:opacity-50 flex items-center gap-2">
                  {bulkValidating ? <Loader2 size={12} className="animate-spin" /> : <Brain size={12} />}
                  {bulkValidating ? 'Validating...' : 'Validate All'}
                </button>
              </div>
            );
          })()}
          {(data.hypotheses || []).map(h => (
            <HypothesisCard key={h.id} h={h} onValidate={validateHyp} validating={validating} bulkValidating={bulkValidating} />
          ))}
        </div>
      )}

      {activeTab === 'overview' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="bg-[#111111] border border-[#27272A] p-4 rounded-sm">
            <h3 className="font-outfit text-sm font-medium text-white mb-3 flex items-center gap-2"><Target size={14} className="text-[#007AFF]" /> TTP Mapping (NLP)</h3>
            <div className="space-y-2">
              {(nlp.tfidf_ttps || []).map(([tid, score]) => (
                <div key={tid} className="flex items-center justify-between py-1.5 border-b border-[#18181B] last:border-0">
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-xs text-[#00F0FF]">{tid}</span>
                    <span className="text-xs text-[#A1A1AA] font-ibm">{MITRE_NAMES[tid]?.[0] || ''}</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <div className="w-20 h-1.5 bg-[#27272A] rounded-full overflow-hidden"><div className="h-full bg-[#007AFF] rounded-full" style={{ width: `${Math.min(score * 100, 100)}%` }} /></div>
                    <span className="text-[10px] font-mono text-[#71717A] w-8 text-right">{score.toFixed(2)}</span>
                  </div>
                </div>
              ))}
            </div>
          </div>
          <div className="bg-[#111111] border border-[#27272A] p-4 rounded-sm">
            <h3 className="font-outfit text-sm font-medium text-white mb-3 flex items-center gap-2"><Tag size={14} className="text-[#FFCC00]" /> Categories</h3>
            <div className="flex flex-wrap gap-2">
              {Object.entries(nlp.categories || {}).map(([cat, info]) => (
                <div key={cat} className="bg-[#161616] border border-[#27272A] px-3 py-1.5 rounded-sm">
                  <span className="text-xs font-mono text-[#FFCC00] uppercase">{cat}</span>
                  <span className="text-[10px] text-[#71717A] ml-2">{info.count} matches</span>
                </div>
              ))}
            </div>
          </div>
          <div className="bg-[#111111] border border-[#27272A] p-4 rounded-sm">
            <h3 className="font-outfit text-sm font-medium text-white mb-3 flex items-center gap-2"><Zap size={14} className="text-[#32D74B]" /> Behaviors</h3>
            <div className="space-y-2 max-h-60 overflow-y-auto">
              {(nlp.behaviors || []).map((b, i) => <p key={i} className="text-xs text-[#A1A1AA] font-ibm leading-relaxed border-l-2 border-[#27272A] pl-3 py-1">{b}</p>)}
              {(!nlp.behaviors || nlp.behaviors.length === 0) && <p className="text-xs text-[#71717A]">No behaviors extracted</p>}
            </div>
          </div>
          <div className="bg-[#111111] border border-[#27272A] p-4 rounded-sm">
            <h3 className="font-outfit text-sm font-medium text-white mb-3 flex items-center gap-2"><Shield size={14} className="text-[#AF52DE]" /> Entities & Keywords</h3>
            {Object.entries(nlp.entities || {}).map(([type, items]) => (
              <div key={type} className="mb-3">
                <span className="text-[10px] font-mono text-[#71717A] uppercase tracking-wider">{type.replace('_', ' ')}</span>
                <div className="flex flex-wrap gap-1 mt-1">{items.map((item, i) => <span key={i} className="bg-[#AF52DE]/10 border border-[#AF52DE]/20 text-[#AF52DE] px-2 py-0.5 rounded-sm text-[10px] font-mono">{item}</span>)}</div>
              </div>
            ))}
            <div className="mt-3">
              <span className="text-[10px] font-mono text-[#71717A] uppercase tracking-wider">Top Keywords</span>
              <div className="flex flex-wrap gap-1 mt-1">{(nlp.keywords || []).slice(0, 10).map(([kw], i) => <span key={i} className="bg-[#007AFF]/10 border border-[#007AFF]/20 text-[#007AFF] px-2 py-0.5 rounded-sm text-[10px] font-mono">{kw}</span>)}</div>
            </div>
          </div>
        </div>
      )}

      {activeTab === 'iocs' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          {Object.entries(nlp.iocs || {}).map(([type, items]) => (
            <div key={type} className="bg-[#111111] border border-[#27272A] p-4 rounded-sm">
              <h3 className="font-mono text-xs text-[#FFCC00] uppercase tracking-wider mb-3">{type} ({items.length})</h3>
              <div className="space-y-1">{items.map((item, i) => <div key={i} className="flex items-center justify-between group py-1 border-b border-[#18181B] last:border-0"><span className="font-mono text-xs text-[#A1A1AA] break-all">{item}</span><CopyBtn text={item} /></div>)}</div>
            </div>
          ))}
          {Object.keys(nlp.iocs || {}).length === 0 && <p className="text-[#71717A] text-sm font-ibm col-span-2">No IOCs extracted</p>}
        </div>
      )}
    </div>
  );
}
