import React, { useState, useEffect, useCallback } from 'react';
import { useParams, Link } from 'react-router-dom';
import { useAuth } from '@/contexts/AuthContext';
import { Prism as SyntaxHighlighter } from 'react-syntax-highlighter';
import { vscDarkPlus } from 'react-syntax-highlighter/dist/esm/styles/prism';
import {
  ArrowLeft, Download, Copy, Check, Loader2, Shield,
  AlertTriangle, Target, Brain, FileSearch, Tag, Zap
} from 'lucide-react';

const TACTIC_COLORS = {
  "Execution": "#FF3B30", "Persistence": "#FF9500", "Defense Evasion": "#FFCC00",
  "Credential Access": "#AF52DE", "Discovery": "#5AC8FA", "Lateral Movement": "#007AFF",
  "Command and Control": "#5856D6", "Impact": "#FF2D55", "Initial Access": "#FF6482",
  "Exfiltration": "#30D158", "Privilege Escalation": "#BF5AF2",
};

function CopyBtn({ text }) {
  const [copied, setCopied] = useState(false);
  const copy = () => { navigator.clipboard.writeText(text); setCopied(true); setTimeout(() => setCopied(false), 2000); };
  return (
    <button onClick={copy} className="text-[#71717A] hover:text-white transition-colors p-1" data-testid="copy-button">
      {copied ? <Check size={14} className="text-[#32D74B]" /> : <Copy size={14} />}
    </button>
  );
}

function ConfBadge({ level, score }) {
  const c = level === 'High' ? '#32D74B' : level === 'Medium' ? '#FFCC00' : '#FF3B30';
  return (
    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-sm text-[10px] font-mono uppercase tracking-wider border"
      style={{ color: c, borderColor: `${c}33`, backgroundColor: `${c}11` }}>
      {level} {score?.toFixed(2)}
    </span>
  );
}

function TacticBadge({ tactic }) {
  const c = TACTIC_COLORS[tactic] || '#007AFF';
  return (
    <span className="px-2 py-0.5 rounded-sm text-[10px] font-mono uppercase tracking-wider border"
      style={{ color: c, borderColor: `${c}33`, backgroundColor: `${c}11` }}>
      {tactic}
    </span>
  );
}

export default function AnalysisView() {
  const { id } = useParams();
  const { api } = useAuth();
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [activeTab, setActiveTab] = useState('overview');
  const [validating, setValidating] = useState(null);
  const [bulkValidating, setBulkValidating] = useState(false);
  const [bulkProgress, setBulkProgress] = useState({ done: 0, total: 0 });

  const load = useCallback(async () => {
    try {
      const { data: d } = await api.get(`/analysis/${id}`);
      setData(d);
    } catch { /* ignore */ }
    setLoading(false);
  }, [api, id]);

  useEffect(() => { load(); }, [load]);

  const validateHyp = async (hypId) => {
    setValidating(hypId);
    try {
      const { data: v } = await api.post(`/analysis/${id}/validate/${hypId}`, { provider: 'openai' });
      setData(prev => ({
        ...prev,
        hypotheses: prev.hypotheses.map(h => h.id === hypId ? { ...h, llm_validation: v } : h)
      }));
    } catch { /* ignore */ }
    setValidating(null);
  };

  const validateAll = async () => {
    const unvalidated = (data?.hypotheses || []).filter(h => !h.llm_validation);
    if (!unvalidated.length) return;
    setBulkValidating(true);
    setBulkProgress({ done: 0, total: unvalidated.length });
    try {
      const { data: result } = await api.post(`/analysis/${id}/validate-all`, { provider: 'openai' });
      if (result?.results) {
        setData(prev => {
          const updated = { ...prev };
          updated.hypotheses = prev.hypotheses.map(h => {
            const r = result.results.find(r => r.id === h.id);
            return r?.validation ? { ...h, llm_validation: r.validation } : h;
          });
          return updated;
        });
        setBulkProgress({ done: result.validated || 0, total: unvalidated.length });
      }
    } catch { /* ignore */ }
    setBulkValidating(false);
  };

  const handleExport = async (fmt) => {
    try {
      const resp = await api.get(`/export/${id}/${fmt}`, { responseType: 'blob' });
      const url = window.URL.createObjectURL(new Blob([resp.data]));
      const a = document.createElement('a');
      a.href = url;
      a.download = `th_agent_${id.slice(0, 8)}.${fmt === 'excel' ? 'xlsx' : 'csv'}`;
      a.click();
      window.URL.revokeObjectURL(url);
    } catch { /* ignore */ }
  };

  if (loading) return <div className="flex items-center justify-center h-64"><Loader2 className="animate-spin text-[#007AFF]" size={24} /></div>;
  if (!data) return <div className="text-[#FF3B30] font-ibm">Analysis not found</div>;

  const nlp = data.nlp_results || {};
  const tabs = [
    { key: 'overview', label: 'Overview', icon: Target },
    { key: 'hypotheses', label: `Hypotheses (${data.hypotheses?.length || 0})`, icon: Brain },
    { key: 'queries', label: `Queries (${data.queries?.length || 0})`, icon: FileSearch },
    { key: 'iocs', label: 'IOCs', icon: AlertTriangle },
  ];

  return (
    <div data-testid="analysis-view">
      <div className="flex items-center gap-4 mb-6">
        <Link to="/app/history" className="text-[#71717A] hover:text-white"><ArrowLeft size={18} /></Link>
        <div className="flex-1 min-w-0">
          <h1 className="font-outfit text-xl font-semibold text-white truncate">{data.title}</h1>
          <p className="text-xs text-[#71717A] font-mono mt-0.5">{data.source_type} | {new Date(data.created_at).toLocaleString()}</p>
        </div>
        <div className="flex gap-2">
          <button data-testid="export-excel" onClick={() => handleExport('excel')} className="bg-transparent border border-[#27272A] text-white px-3 py-1.5 rounded-sm text-xs font-ibm hover:bg-[#161616] flex items-center gap-1.5"><Download size={12} /> Excel</button>
          <button data-testid="export-csv" onClick={() => handleExport('csv')} className="bg-transparent border border-[#27272A] text-white px-3 py-1.5 rounded-sm text-xs font-ibm hover:bg-[#161616] flex items-center gap-1.5"><Download size={12} /> CSV</button>
        </div>
      </div>

      <div className="flex gap-1 mb-6 border-b border-[#27272A] pb-px">
        {tabs.map(t => (
          <button key={t.key} onClick={() => setActiveTab(t.key)} data-testid={`tab-${t.key}`}
            className={`flex items-center gap-1.5 px-3 py-2 text-sm font-ibm transition-colors border-b-2 -mb-px ${activeTab === t.key ? 'border-[#007AFF] text-white' : 'border-transparent text-[#71717A] hover:text-[#A1A1AA]'}`}>
            <t.icon size={14} /> {t.label}
          </button>
        ))}
      </div>

      {activeTab === 'overview' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="bg-[#111111] border border-[#27272A] p-4 rounded-sm">
            <h3 className="font-outfit text-sm font-medium text-white mb-3 flex items-center gap-2"><Target size={14} className="text-[#007AFF]" /> TTP Mapping</h3>
            <div className="space-y-2">
              {(nlp.tfidf_ttps || []).map(([tid, score]) => (
                <div key={tid} className="flex items-center justify-between py-1.5 border-b border-[#18181B] last:border-0">
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-xs text-[#00F0FF]">{tid}</span>
                    <span className="text-xs text-[#A1A1AA] font-ibm">{data.hypotheses?.find(h => h.technique_id === tid)?.technique_name || ''}</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <div className="w-20 h-1.5 bg-[#27272A] rounded-full overflow-hidden">
                      <div className="h-full bg-[#007AFF] rounded-full" style={{ width: `${Math.min(score * 100, 100)}%` }} />
                    </div>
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
              {(nlp.behaviors || []).map((b, i) => (
                <p key={i} className="text-xs text-[#A1A1AA] font-ibm leading-relaxed border-l-2 border-[#27272A] pl-3 py-1">{b}</p>
              ))}
              {(!nlp.behaviors || nlp.behaviors.length === 0) && <p className="text-xs text-[#71717A]">No behaviors extracted</p>}
            </div>
          </div>

          <div className="bg-[#111111] border border-[#27272A] p-4 rounded-sm">
            <h3 className="font-outfit text-sm font-medium text-white mb-3 flex items-center gap-2"><Shield size={14} className="text-[#AF52DE]" /> Entities & Keywords</h3>
            {Object.entries(nlp.entities || {}).map(([type, items]) => (
              <div key={type} className="mb-3">
                <span className="text-[10px] font-mono text-[#71717A] uppercase tracking-wider">{type.replace('_', ' ')}</span>
                <div className="flex flex-wrap gap-1 mt-1">
                  {items.map((item, i) => (
                    <span key={i} className="bg-[#AF52DE]/10 border border-[#AF52DE]/20 text-[#AF52DE] px-2 py-0.5 rounded-sm text-[10px] font-mono">{item}</span>
                  ))}
                </div>
              </div>
            ))}
            <div className="mt-3">
              <span className="text-[10px] font-mono text-[#71717A] uppercase tracking-wider">Top Keywords</span>
              <div className="flex flex-wrap gap-1 mt-1">
                {(nlp.keywords || []).slice(0, 10).map(([kw, s], i) => (
                  <span key={i} className="bg-[#007AFF]/10 border border-[#007AFF]/20 text-[#007AFF] px-2 py-0.5 rounded-sm text-[10px] font-mono">{kw}</span>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}

      {activeTab === 'hypotheses' && (
        <div className="space-y-3">
          {(() => {
            const unvalidated = (data.hypotheses || []).filter(h => !h.llm_validation);
            return unvalidated.length > 0 && (
              <div className="flex items-center justify-between bg-[#111111] border border-[#27272A] px-4 py-3 rounded-sm mb-1">
                <div>
                  <span className="text-sm text-white font-ibm">{unvalidated.length} unvalidated hypothesis{unvalidated.length > 1 ? 'es' : ''}</span>
                  {bulkValidating && <span className="text-xs text-[#71717A] font-mono ml-3">Processing...</span>}
                </div>
                <button
                  data-testid="validate-all-button"
                  onClick={validateAll}
                  disabled={bulkValidating}
                  className="bg-[#007AFF] text-white px-4 py-1.5 rounded-sm text-xs font-ibm hover:bg-[#0066D6] disabled:opacity-50 flex items-center gap-2"
                >
                  {bulkValidating ? <Loader2 size={12} className="animate-spin" /> : <Brain size={12} />}
                  {bulkValidating ? `Validating...` : 'Validate All'}
                </button>
              </div>
            );
          })()}
          {(data.hypotheses || []).map(h => (
            <div key={h.id} data-testid={`hypothesis-${h.id}`} className="bg-[#111111] border border-[#27272A] p-4 rounded-sm hover:border-[#3F3F46] transition-colors">
              <div className="flex items-start justify-between gap-4 mb-2">
                <div className="flex items-center gap-2 flex-wrap">
                  <span className="font-mono text-xs text-[#00F0FF]">{h.technique_id}</span>
                  <TacticBadge tactic={h.tactic} />
                  <ConfBadge level={h.confidence} score={h.confidence_score} />
                </div>
                {!h.llm_validation ? (
                  <button onClick={() => validateHyp(h.id)} disabled={validating === h.id} data-testid={`validate-${h.id}`}
                    className="bg-[#007AFF] text-white px-3 py-1 rounded-sm text-xs font-ibm hover:bg-[#0066D6] disabled:opacity-50 flex items-center gap-1.5 whitespace-nowrap">
                    {validating === h.id ? <Loader2 size={12} className="animate-spin" /> : <Brain size={12} />}
                    Validate
                  </button>
                ) : (
                  <span className={`text-[10px] font-mono px-2 py-0.5 rounded-sm border ${h.llm_validation.score >= 0.7 ? 'text-[#32D74B] border-[#32D74B]/20 bg-[#32D74B]/10' : h.llm_validation.score >= 0.4 ? 'text-[#FFCC00] border-[#FFCC00]/20 bg-[#FFCC00]/10' : 'text-[#FF3B30] border-[#FF3B30]/20 bg-[#FF3B30]/10'}`}>
                    LLM: {h.llm_validation.score?.toFixed(2)}
                  </span>
                )}
              </div>
              <p className="text-sm text-[#A1A1AA] font-ibm leading-relaxed">{h.text}</p>
              {h.llm_validation?.feedback && (
                <p className="mt-2 text-xs text-[#71717A] font-ibm bg-[#0A0A0A] px-3 py-2 rounded-sm border border-[#18181B]">
                  LLM: {h.llm_validation.feedback}
                </p>
              )}
            </div>
          ))}
        </div>
      )}

      {activeTab === 'queries' && (
        <div className="space-y-4">
          {['sigma', 'kql', 'crowdstrike', 'sentinelone'].map(platform => {
            const pQueries = (data.queries || []).filter(q => q.platform === platform);
            if (!pQueries.length) return null;
            return (
              <div key={platform}>
                <h3 className="font-outfit text-sm font-medium text-white mb-2 uppercase tracking-wider">{platform === 'kql' ? 'KQL / MDE' : platform === 'crowdstrike' ? 'CrowdStrike LogScale' : platform === 'sentinelone' ? 'SentinelOne' : 'Sigma'}</h3>
                <div className="space-y-2">
                  {pQueries.map((q, i) => (
                    <div key={i} className="bg-[#0A0A0A] border border-[#27272A] rounded-sm overflow-hidden">
                      <div className="flex items-center justify-between px-3 py-1.5 border-b border-[#18181B]">
                        <span className="text-[10px] font-mono text-[#00F0FF]">{q.technique_id} - {q.technique_name}</span>
                        <CopyBtn text={q.query} />
                      </div>
                      <SyntaxHighlighter language="sql" style={vscDarkPlus} customStyle={{ margin: 0, padding: '12px 16px', fontSize: '12px', background: '#0A0A0A', lineHeight: '1.6' }} wrapLongLines>
                        {q.query}
                      </SyntaxHighlighter>
                    </div>
                  ))}
                </div>
              </div>
            );
          })}
        </div>
      )}

      {activeTab === 'iocs' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          {Object.entries(nlp.iocs || {}).map(([type, items]) => (
            <div key={type} className="bg-[#111111] border border-[#27272A] p-4 rounded-sm">
              <h3 className="font-mono text-xs text-[#FFCC00] uppercase tracking-wider mb-3">{type} ({items.length})</h3>
              <div className="space-y-1">
                {items.map((item, i) => (
                  <div key={i} className="flex items-center justify-between group py-1 border-b border-[#18181B] last:border-0">
                    <span className="font-mono text-xs text-[#A1A1AA] break-all">{item}</span>
                    <CopyBtn text={item} />
                  </div>
                ))}
              </div>
            </div>
          ))}
          {Object.keys(nlp.iocs || {}).length === 0 && (
            <p className="text-[#71717A] text-sm font-ibm col-span-2">No IOCs extracted from this article</p>
          )}
        </div>
      )}
    </div>
  );
}
