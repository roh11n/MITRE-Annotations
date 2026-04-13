import React, { useState, useEffect } from 'react';
import { useAuth } from '@/contexts/AuthContext';
import { Brain, Loader2, Search, Filter } from 'lucide-react';

const TACTIC_COLORS = {
  "Execution": "#FF3B30", "Persistence": "#FF9500", "Defense Evasion": "#FFCC00",
  "Credential Access": "#AF52DE", "Discovery": "#5AC8FA", "Lateral Movement": "#007AFF",
  "Command and Control": "#5856D6", "Impact": "#FF2D55", "Initial Access": "#FF6482",
  "Exfiltration": "#30D158", "Privilege Escalation": "#BF5AF2",
};

export default function HypothesisCollection() {
  const { api } = useAuth();
  const [hypotheses, setHypotheses] = useState([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [filterTactic, setFilterTactic] = useState('');
  const [validating, setValidating] = useState(null);

  useEffect(() => {
    (async () => {
      try {
        const { data } = await api.get('/hypotheses');
        setHypotheses(data);
      } catch { /* ignore */ }
      setLoading(false);
    })();
  }, [api]);

  const validateHyp = async (h) => {
    setValidating(h.id);
    try {
      const { data: v } = await api.post(`/analysis/${h.analysis_id}/validate/${h.id}`, { provider: 'openai' });
      setHypotheses(prev => prev.map(hyp => hyp.id === h.id && hyp.analysis_id === h.analysis_id ? { ...hyp, llm_validation: v } : hyp));
    } catch { /* ignore */ }
    setValidating(null);
  };

  const tactics = [...new Set(hypotheses.map(h => h.tactic))].sort();
  const filtered = hypotheses.filter(h => {
    if (filterTactic && h.tactic !== filterTactic) return false;
    if (search && !h.text.toLowerCase().includes(search.toLowerCase()) && !h.technique_id.toLowerCase().includes(search.toLowerCase())) return false;
    return true;
  });

  if (loading) return <div className="flex items-center justify-center h-64"><Loader2 className="animate-spin text-[#007AFF]" size={24} /></div>;

  return (
    <div data-testid="hypothesis-collection">
      <h1 className="font-outfit text-2xl font-semibold text-white mb-1">Hypothesis Collection</h1>
      <p className="text-[#71717A] text-sm font-ibm mb-6">{hypotheses.length} hypotheses across all analyses</p>

      <div className="flex gap-3 mb-6 flex-wrap">
        <div className="relative flex-1 min-w-[200px]">
          <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-[#71717A]" />
          <input
            data-testid="hypothesis-search"
            value={search}
            onChange={e => setSearch(e.target.value)}
            placeholder="Search hypotheses..."
            className="w-full bg-[#050505] border border-[#27272A] text-white pl-9 pr-3 py-2 rounded-sm font-ibm text-sm focus:border-[#007AFF] outline-none"
          />
        </div>
        <div className="relative">
          <Filter size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-[#71717A]" />
          <select
            data-testid="hypothesis-filter"
            value={filterTactic}
            onChange={e => setFilterTactic(e.target.value)}
            className="bg-[#050505] border border-[#27272A] text-white pl-9 pr-8 py-2 rounded-sm font-ibm text-sm focus:border-[#007AFF] outline-none appearance-none"
          >
            <option value="">All Tactics</option>
            {tactics.map(t => <option key={t} value={t}>{t}</option>)}
          </select>
        </div>
      </div>

      <div className="space-y-3">
        {filtered.map((h, i) => {
          const c = TACTIC_COLORS[h.tactic] || '#007AFF';
          return (
            <div key={`${h.analysis_id}-${h.id}-${i}`} className="bg-[#111111] border border-[#27272A] p-4 rounded-sm hover:border-[#3F3F46] transition-colors">
              <div className="flex items-start justify-between gap-4 mb-2">
                <div className="flex items-center gap-2 flex-wrap">
                  <span className="font-mono text-xs text-[#00F0FF]">{h.technique_id}</span>
                  <span className="px-2 py-0.5 rounded-sm text-[10px] font-mono uppercase tracking-wider border" style={{ color: c, borderColor: `${c}33`, backgroundColor: `${c}11` }}>{h.tactic}</span>
                  <span className={`px-2 py-0.5 rounded-sm text-[10px] font-mono uppercase tracking-wider border ${h.confidence === 'High' ? 'text-[#32D74B] border-[#32D74B]/20 bg-[#32D74B]/10' : h.confidence === 'Medium' ? 'text-[#FFCC00] border-[#FFCC00]/20 bg-[#FFCC00]/10' : 'text-[#FF3B30] border-[#FF3B30]/20 bg-[#FF3B30]/10'}`}>{h.confidence}</span>
                </div>
                {!h.llm_validation ? (
                  <button onClick={() => validateHyp(h)} disabled={validating === h.id} data-testid={`validate-hyp-${i}`}
                    className="bg-[#007AFF] text-white px-3 py-1 rounded-sm text-xs font-ibm hover:bg-[#0066D6] disabled:opacity-50 flex items-center gap-1.5 whitespace-nowrap">
                    {validating === h.id ? <Loader2 size={12} className="animate-spin" /> : <Brain size={12} />} Validate
                  </button>
                ) : (
                  <span className={`text-[10px] font-mono px-2 py-0.5 rounded-sm border ${h.llm_validation.score >= 0.7 ? 'text-[#32D74B] border-[#32D74B]/20 bg-[#32D74B]/10' : 'text-[#FFCC00] border-[#FFCC00]/20 bg-[#FFCC00]/10'}`}>
                    LLM: {h.llm_validation.score?.toFixed(2)}
                  </span>
                )}
              </div>
              <p className="text-sm text-[#A1A1AA] font-ibm leading-relaxed">{h.text}</p>
              <p className="text-[10px] text-[#71717A] font-mono mt-2">Source: {h.analysis_title}</p>
              {h.llm_validation?.feedback && (
                <p className="mt-2 text-xs text-[#71717A] font-ibm bg-[#0A0A0A] px-3 py-2 rounded-sm border border-[#18181B]">LLM: {h.llm_validation.feedback}</p>
              )}
            </div>
          );
        })}
        {filtered.length === 0 && <p className="text-[#71717A] text-sm font-ibm text-center py-8">No hypotheses found. Run an analysis first.</p>}
      </div>
    </div>
  );
}
