import React, { useState, useEffect } from 'react';
import { Link } from 'react-router-dom';
import { useAuth } from '@/contexts/AuthContext';
import { Clock, Trash2, Loader2, ExternalLink, Target, FileText } from 'lucide-react';

export default function AnalysisHistory() {
  const { api } = useAuth();
  const [analyses, setAnalyses] = useState([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    (async () => {
      try {
        const { data } = await api.get('/analysis/history');
        setAnalyses(data);
      } catch { /* ignore */ }
      setLoading(false);
    })();
  }, [api]);

  const handleDelete = async (id) => {
    try {
      await api.delete(`/analysis/${id}`);
      setAnalyses(prev => prev.filter(a => a.id !== id));
    } catch { /* ignore */ }
  };

  if (loading) return <div className="flex items-center justify-center h-64"><Loader2 className="animate-spin text-[#007AFF]" size={24} /></div>;

  return (
    <div data-testid="analysis-history">
      <h1 className="font-outfit text-2xl font-semibold text-white mb-1">Analysis History</h1>
      <p className="text-[#71717A] text-sm font-ibm mb-6">{analyses.length} past analyses</p>

      {analyses.length === 0 ? (
        <div className="text-center py-16">
          <FileText size={32} className="text-[#27272A] mx-auto mb-4" />
          <p className="text-[#71717A] font-ibm mb-4">No analyses yet</p>
          <Link to="/app/new" className="bg-[#007AFF] text-white px-4 py-2 rounded-sm text-sm font-ibm hover:bg-[#0066D6]" data-testid="start-analysis-link">
            Start your first analysis
          </Link>
        </div>
      ) : (
        <div className="space-y-2">
          {analyses.map(a => (
            <div key={a.id} className="bg-[#111111] border border-[#27272A] rounded-sm hover:border-[#3F3F46] transition-colors">
              <div className="flex items-center gap-4 p-4">
                <div className="flex-1 min-w-0">
                  <Link to={`/app/analysis/${a.id}`} className="font-ibm text-sm text-white hover:text-[#007AFF] transition-colors truncate block" data-testid={`analysis-link-${a.id}`}>
                    {a.title || 'Untitled Analysis'}
                  </Link>
                  <div className="flex items-center gap-3 mt-1">
                    <span className="text-[10px] font-mono text-[#71717A] flex items-center gap-1">
                      <Clock size={10} /> {new Date(a.created_at).toLocaleString()}
                    </span>
                    <span className="text-[10px] font-mono text-[#00F0FF] uppercase">{a.source_type}</span>
                    {a.source_url && (
                      <a href={a.source_url} target="_blank" rel="noreferrer" className="text-[10px] text-[#007AFF] hover:underline flex items-center gap-0.5">
                        <ExternalLink size={9} /> source
                      </a>
                    )}
                  </div>
                </div>
                <div className="flex items-center gap-4 flex-shrink-0">
                  <div className="text-center">
                    <span className="block text-lg font-outfit font-semibold text-white">{a.hypotheses?.length || 0}</span>
                    <span className="text-[9px] text-[#71717A] font-mono uppercase">Hypotheses</span>
                  </div>
                  <div className="text-center">
                    <span className="block text-lg font-outfit font-semibold text-[#00F0FF]">{(a.nlp_results?.tfidf_ttps || []).length}</span>
                    <span className="text-[9px] text-[#71717A] font-mono uppercase">TTPs</span>
                  </div>
                  <div className="flex items-center gap-1">
                    <Link to={`/app/analysis/${a.id}`} className="text-[#71717A] hover:text-[#007AFF] p-1.5" data-testid={`view-${a.id}`}>
                      <Target size={14} />
                    </Link>
                    <button onClick={() => handleDelete(a.id)} className="text-[#71717A] hover:text-[#FF3B30] p-1.5" data-testid={`delete-${a.id}`}>
                      <Trash2 size={14} />
                    </button>
                  </div>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
