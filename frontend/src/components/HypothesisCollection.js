import React, { useState, useEffect } from 'react';
import { useAuth } from '@/contexts/AuthContext';
import { Brain, Loader2, Search, Filter, Tag, X, Plus, Sparkles, LayoutGrid, List } from 'lucide-react';

const TACTIC_COLORS = {
  "Execution": "#FF3B30", "Persistence": "#FF9500", "Defense Evasion": "#FFCC00",
  "Credential Access": "#AF52DE", "Discovery": "#5AC8FA", "Lateral Movement": "#007AFF",
  "Command and Control": "#5856D6", "Impact": "#FF2D55", "Initial Access": "#FF6482",
  "Exfiltration": "#30D158", "Privilege Escalation": "#BF5AF2",
};

function TagBadge({ tag, onRemove }) {
  return (
    <span className="inline-flex items-center gap-1 bg-[#007AFF]/10 border border-[#007AFF]/20 text-[#007AFF] px-1.5 py-0.5 rounded-sm text-[9px] font-mono">
      {tag}
      {onRemove && <button onClick={onRemove} className="hover:text-white"><X size={8} /></button>}
    </span>
  );
}

function TagEditor({ tags, onSave, allTags }) {
  const [editing, setEditing] = useState(false);
  const [input, setInput] = useState('');
  const [localTags, setLocalTags] = useState(tags || []);

  const addTag = (t) => {
    const clean = t.trim().toLowerCase();
    if (clean && !localTags.includes(clean)) {
      const updated = [...localTags, clean];
      setLocalTags(updated);
      onSave(updated);
    }
    setInput('');
  };

  const removeTag = (t) => {
    const updated = localTags.filter(x => x !== t);
    setLocalTags(updated);
    onSave(updated);
  };

  const suggestions = allTags.filter(t => !localTags.includes(t) && t.includes(input.toLowerCase())).slice(0, 5);

  if (!editing) {
    return (
      <div className="flex items-center gap-1 flex-wrap mt-2">
        {localTags.map(t => <TagBadge key={t} tag={t} />)}
        <button onClick={() => setEditing(true)} className="text-[#71717A] hover:text-[#007AFF] transition-colors" data-testid="edit-tags-btn"><Plus size={12} /></button>
      </div>
    );
  }

  return (
    <div className="mt-2 space-y-1.5">
      <div className="flex items-center gap-1 flex-wrap">
        {localTags.map(t => <TagBadge key={t} tag={t} onRemove={() => removeTag(t)} />)}
      </div>
      <div className="flex gap-1">
        <input
          value={input}
          onChange={e => setInput(e.target.value)}
          onKeyDown={e => { if (e.key === 'Enter' && input.trim()) { addTag(input); } if (e.key === 'Escape') setEditing(false); }}
          placeholder="Add tag..."
          className="bg-[#0A0A0A] border border-[#27272A] text-white px-2 py-1 rounded-sm font-mono text-[10px] focus:border-[#007AFF] outline-none w-32"
          data-testid="tag-input"
          autoFocus
        />
        <button onClick={() => setEditing(false)} className="text-[#71717A] text-xs hover:text-white"><X size={12} /></button>
      </div>
      {suggestions.length > 0 && input && (
        <div className="flex gap-1 flex-wrap">
          {suggestions.map(s => (
            <button key={s} onClick={() => addTag(s)} className="bg-[#161616] border border-[#27272A] px-2 py-0.5 rounded-sm text-[9px] font-mono text-[#A1A1AA] hover:text-white hover:border-[#3F3F46]">{s}</button>
          ))}
        </div>
      )}
    </div>
  );
}

export default function HypothesisCollection() {
  const { api } = useAuth();
  const [hypotheses, setHypotheses] = useState([]);
  const [allTags, setAllTags] = useState([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [filterTactic, setFilterTactic] = useState('');
  const [filterTag, setFilterTag] = useState('');
  const [groupBy, setGroupBy] = useState('none');
  const [validating, setValidating] = useState(null);

  useEffect(() => {
    (async () => {
      try {
        const [hypsRes, tagsRes] = await Promise.all([api.get('/hypotheses'), api.get('/tags')]);
        setHypotheses(hypsRes.data);
        setAllTags(tagsRes.data);
      } catch {}
      setLoading(false);
    })();
  }, [api]);

  const validateHyp = async (h) => {
    setValidating(h.id);
    try {
      const { data: v } = await api.post(`/analysis/${h.analysis_id}/validate/${h.id}`, { provider: 'openai' });
      setHypotheses(prev => prev.map(hyp => hyp.id === h.id && hyp.analysis_id === h.analysis_id ? { ...hyp, llm_validation: v } : hyp));
    } catch {}
    setValidating(null);
  };

  const updateTags = async (h, newTags) => {
    try {
      await api.put(`/analysis/${h.analysis_id}/hypothesis/${h.id}/tags`, { tags: newTags });
      setHypotheses(prev => prev.map(hyp => hyp.id === h.id && hyp.analysis_id === h.analysis_id ? { ...hyp, tags: newTags } : hyp));
      const uniqueTags = new Set(allTags);
      newTags.forEach(t => uniqueTags.add(t));
      setAllTags(Array.from(uniqueTags).sort());
    } catch {}
  };

  const tactics = [...new Set(hypotheses.map(h => h.tactic))].sort();
  const tagOptions = [...new Set(hypotheses.flatMap(h => h.tags || []))].sort();

  const filtered = hypotheses.filter(h => {
    if (filterTactic && h.tactic !== filterTactic) return false;
    if (filterTag && !(h.tags || []).includes(filterTag)) return false;
    if (search) {
      const s = search.toLowerCase();
      if (!h.text?.toLowerCase().includes(s) && !h.technique_id?.toLowerCase().includes(s) && !(h.title || '').toLowerCase().includes(s)) return false;
    }
    return true;
  });

  const grouped = {};
  if (groupBy === 'tactic') {
    filtered.forEach(h => { const k = h.tactic || 'Unknown'; (grouped[k] = grouped[k] || []).push(h); });
  } else if (groupBy === 'tag') {
    filtered.forEach(h => { const tags = (h.tags || []); if (tags.length === 0) (grouped['Untagged'] = grouped['Untagged'] || []).push(h); else tags.forEach(t => (grouped[t] = grouped[t] || []).push(h)); });
  } else if (groupBy === 'confidence') {
    filtered.forEach(h => { const k = h.confidence || 'Unknown'; (grouped[k] = grouped[k] || []).push(h); });
  }

  if (loading) return <div className="flex items-center justify-center h-64"><Loader2 className="animate-spin text-[#007AFF]" size={24} /></div>;

  const renderHyp = (h, i) => {
    const c = TACTIC_COLORS[h.tactic] || '#007AFF';
    return (
      <div key={`${h.analysis_id}-${h.id}-${i}`} className="bg-[#111111] border border-[#27272A] p-4 rounded-sm hover:border-[#3F3F46] transition-colors">
        <div className="flex items-start justify-between gap-4 mb-1.5">
          <div className="flex-1 min-w-0">
            {h.title && <h4 className="font-outfit text-sm font-medium text-white mb-1">{h.title}</h4>}
            <div className="flex items-center gap-2 flex-wrap">
              {(h.technique_ids || [h.technique_id]).map(tid => <span key={tid} className="font-mono text-[10px] text-[#00F0FF]">{tid}</span>)}
              <span className="px-2 py-0.5 rounded-sm text-[10px] font-mono uppercase tracking-wider border" style={{ color: c, borderColor: `${c}33`, backgroundColor: `${c}11` }}>{h.tactic}</span>
              <span className={`px-2 py-0.5 rounded-sm text-[10px] font-mono uppercase tracking-wider border ${h.confidence === 'High' ? 'text-[#32D74B] border-[#32D74B]/20 bg-[#32D74B]/10' : h.confidence === 'Medium' ? 'text-[#FFCC00] border-[#FFCC00]/20 bg-[#FFCC00]/10' : 'text-[#FF3B30] border-[#FF3B30]/20 bg-[#FF3B30]/10'}`}>{h.confidence}</span>
              {h.source === 'llm' && <span className="flex items-center gap-0.5 text-[#32D74B] text-[9px] font-mono"><Sparkles size={9} />LLM</span>}
            </div>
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
        <TagEditor tags={h.tags || []} onSave={(newTags) => updateTags(h, newTags)} allTags={allTags} />
        <p className="text-[9px] text-[#3F3F46] font-mono mt-2">Source: {h.analysis_title}</p>
        {h.llm_validation?.feedback && <p className="mt-1.5 text-xs text-[#71717A] font-ibm bg-[#0A0A0A] px-3 py-2 rounded-sm border border-[#18181B]">LLM: {h.llm_validation.feedback}</p>}
      </div>
    );
  };

  return (
    <div data-testid="hypothesis-collection">
      <h1 className="font-outfit text-2xl font-semibold text-white mb-1">Hypothesis Collection</h1>
      <p className="text-[#71717A] text-sm font-ibm mb-6">{hypotheses.length} hypotheses across all analyses</p>

      <div className="flex gap-3 mb-6 flex-wrap items-center">
        <div className="relative flex-1 min-w-[200px]">
          <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-[#71717A]" />
          <input data-testid="hypothesis-search" value={search} onChange={e => setSearch(e.target.value)} placeholder="Search hypotheses..."
            className="w-full bg-[#050505] border border-[#27272A] text-white pl-9 pr-3 py-2 rounded-sm font-ibm text-sm focus:border-[#007AFF] outline-none" />
        </div>
        <div className="relative">
          <Filter size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-[#71717A]" />
          <select data-testid="hypothesis-filter-tactic" value={filterTactic} onChange={e => setFilterTactic(e.target.value)}
            className="bg-[#050505] border border-[#27272A] text-white pl-9 pr-8 py-2 rounded-sm font-ibm text-sm focus:border-[#007AFF] outline-none appearance-none">
            <option value="">All Tactics</option>
            {tactics.map(t => <option key={t} value={t}>{t}</option>)}
          </select>
        </div>
        <div className="relative">
          <Tag size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-[#71717A]" />
          <select data-testid="hypothesis-filter-tag" value={filterTag} onChange={e => setFilterTag(e.target.value)}
            className="bg-[#050505] border border-[#27272A] text-white pl-9 pr-8 py-2 rounded-sm font-ibm text-sm focus:border-[#007AFF] outline-none appearance-none">
            <option value="">All Tags</option>
            {tagOptions.map(t => <option key={t} value={t}>{t}</option>)}
          </select>
        </div>
        <div className="flex border border-[#27272A] rounded-sm overflow-hidden">
          {[{ key: 'none', icon: List, label: 'Flat' }, { key: 'tactic', icon: LayoutGrid, label: 'Tactic' }, { key: 'tag', icon: Tag, label: 'Tag' }].map(g => (
            <button key={g.key} onClick={() => setGroupBy(g.key)} data-testid={`group-${g.key}`}
              className={`px-3 py-2 text-xs font-ibm flex items-center gap-1.5 transition-colors ${groupBy === g.key ? 'bg-[#111111] text-white' : 'text-[#71717A] hover:text-white'}`}>
              <g.icon size={12} /> {g.label}
            </button>
          ))}
        </div>
      </div>

      {groupBy === 'none' ? (
        <div className="space-y-3">{filtered.map((h, i) => renderHyp(h, i))}</div>
      ) : (
        <div className="space-y-6">
          {Object.entries(grouped).sort((a, b) => b[1].length - a[1].length).map(([group, items]) => (
            <div key={group}>
              <div className="flex items-center gap-2 mb-3">
                <h3 className="font-outfit text-sm font-medium text-white">{group}</h3>
                <span className="bg-[#27272A] text-[#A1A1AA] px-2 py-0.5 rounded-sm text-[10px] font-mono">{items.length}</span>
              </div>
              <div className="space-y-3">{items.map((h, i) => renderHyp(h, i))}</div>
            </div>
          ))}
        </div>
      )}

      {filtered.length === 0 && <p className="text-[#71717A] text-sm font-ibm text-center py-8">No hypotheses found. Run an analysis first.</p>}
    </div>
  );
}
