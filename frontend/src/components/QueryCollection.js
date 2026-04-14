import React, { useState, useEffect } from 'react';
import { useParams } from 'react-router-dom';
import { useAuth } from '@/contexts/AuthContext';
import { Prism as SyntaxHighlighter } from 'react-syntax-highlighter';
import { vscDarkPlus } from 'react-syntax-highlighter/dist/esm/styles/prism';
import { Copy, Check, Loader2, Search, Code } from 'lucide-react';

function CopyBtn({ text }) {
  const [copied, setCopied] = useState(false);
  const copy = () => { navigator.clipboard.writeText(text); setCopied(true); setTimeout(() => setCopied(false), 2000); };
  return (
    <button onClick={copy} className="text-[#71717A] hover:text-white transition-colors p-1" data-testid="copy-query-btn">
      {copied ? <Check size={14} className="text-[#32D74B]" /> : <Copy size={14} />}
    </button>
  );
}

const PLATFORM_LABELS = {
  sigma: 'Sigma',
  kql: 'KQL / MDE',
  crowdstrike: 'CrowdStrike LogScale',
  sentinelone: 'SentinelOne Power Query',
  google_secops: 'Google SecOps (Chronicle)',
  paloalto_xql: 'Palo Alto XDR XQL',
};

export default function QueryCollection() {
  const { platform } = useParams();
  const { api } = useAuth();
  const [queries, setQueries] = useState([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');

  useEffect(() => {
    (async () => {
      setLoading(true);
      try {
        const params = platform ? `?platform=${platform}` : '';
        const { data } = await api.get(`/queries${params}`);
        setQueries(data);
      } catch { /* ignore */ }
      setLoading(false);
    })();
  }, [api, platform]);

  const filtered = queries.filter(q => {
    if (!search) return true;
    const s = search.toLowerCase();
    return q.technique_id?.toLowerCase().includes(s) || q.technique_name?.toLowerCase().includes(s) || q.query?.toLowerCase().includes(s);
  });

  const grouped = {};
  filtered.forEach(q => {
    const key = q.platform;
    if (!grouped[key]) grouped[key] = [];
    grouped[key].push(q);
  });

  if (loading) return <div className="flex items-center justify-center h-64"><Loader2 className="animate-spin text-[#007AFF]" size={24} /></div>;

  return (
    <div data-testid="query-collection">
      <h1 className="font-outfit text-2xl font-semibold text-white mb-1">
        {platform ? (PLATFORM_LABELS[platform] || platform) + ' Queries' : 'Query Collection'}
      </h1>
      <p className="text-[#71717A] text-sm font-ibm mb-6">{queries.length} detection queries across all analyses</p>

      <div className="relative mb-6 max-w-md">
        <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-[#71717A]" />
        <input
          data-testid="query-search"
          value={search}
          onChange={e => setSearch(e.target.value)}
          placeholder="Search by technique or keyword..."
          className="w-full bg-[#050505] border border-[#27272A] text-white pl-9 pr-3 py-2 rounded-sm font-ibm text-sm focus:border-[#007AFF] outline-none"
        />
      </div>

      {Object.entries(grouped).map(([plat, pQueries]) => (
        <div key={plat} className="mb-8">
          <h2 className="font-outfit text-sm font-medium text-white mb-3 uppercase tracking-wider flex items-center gap-2">
            <Code size={14} className="text-[#007AFF]" />
            {PLATFORM_LABELS[plat] || plat}
            <span className="text-[10px] text-[#71717A] font-mono normal-case">({pQueries.length})</span>
          </h2>
          <div className="space-y-2">
            {pQueries.map((q, i) => (
              <div key={`${q.technique_id}-${i}`} className="bg-[#0A0A0A] border border-[#27272A] rounded-sm overflow-hidden">
                <div className="flex items-center justify-between px-3 py-1.5 border-b border-[#18181B]">
                  <div className="flex items-center gap-2">
                    <span className="text-[10px] font-mono text-[#00F0FF]">{q.technique_id}</span>
                    <span className="text-[10px] font-ibm text-[#71717A]">{q.technique_name}</span>
                    {q.analysis_title && <span className="text-[10px] text-[#3F3F46] font-mono">| {q.analysis_title}</span>}
                  </div>
                  <CopyBtn text={q.query} />
                </div>
                <SyntaxHighlighter language="sql" style={vscDarkPlus} customStyle={{ margin: 0, padding: '12px 16px', fontSize: '11px', background: '#0A0A0A', lineHeight: '1.6' }} wrapLongLines>
                  {q.query}
                </SyntaxHighlighter>
              </div>
            ))}
          </div>
        </div>
      ))}

      {filtered.length === 0 && <p className="text-[#71717A] text-sm font-ibm text-center py-8">No queries found. Run an analysis first.</p>}
    </div>
  );
}
