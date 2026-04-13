import React, { useState, useEffect } from 'react';
import { Link } from 'react-router-dom';
import { useAuth } from '@/contexts/AuthContext';
import {
  Target, Brain, Code, FileSearch, Loader2, TrendingUp,
  Shield, AlertTriangle, BarChart3, ArrowRight, CheckCircle
} from 'lucide-react';

const TACTIC_COLORS = {
  "Execution": "#FF3B30", "Persistence": "#FF9500", "Defense Evasion": "#FFCC00",
  "Credential Access": "#AF52DE", "Discovery": "#5AC8FA", "Lateral Movement": "#007AFF",
  "Command and Control": "#5856D6", "Impact": "#FF2D55", "Initial Access": "#FF6482",
  "Exfiltration": "#30D158", "Privilege Escalation": "#BF5AF2",
};

function StatCard({ icon: Icon, label, value, color, sub }) {
  return (
    <div className="bg-[#111111] border border-[#27272A] p-4 rounded-sm hover:border-[#3F3F46] transition-colors">
      <div className="flex items-center gap-2 mb-2">
        <Icon size={14} style={{ color }} />
        <span className="text-[10px] font-mono text-[#71717A] uppercase tracking-wider">{label}</span>
      </div>
      <p className="font-outfit text-2xl font-semibold text-white">{value}</p>
      {sub && <p className="text-[10px] text-[#71717A] font-ibm mt-1">{sub}</p>}
    </div>
  );
}

function BarItem({ label, value, max, color }) {
  const pct = max > 0 ? (value / max) * 100 : 0;
  return (
    <div className="flex items-center gap-3 py-1.5">
      <span className="text-xs font-ibm text-[#A1A1AA] w-32 truncate">{label}</span>
      <div className="flex-1 h-2 bg-[#27272A] rounded-full overflow-hidden">
        <div className="h-full rounded-full transition-all duration-500" style={{ width: `${pct}%`, backgroundColor: color }} />
      </div>
      <span className="text-[10px] font-mono text-[#71717A] w-6 text-right">{value}</span>
    </div>
  );
}

export default function Dashboard() {
  const { api } = useAuth();
  const [stats, setStats] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    (async () => {
      try {
        const { data } = await api.get('/dashboard/stats');
        setStats(data);
      } catch { /* ignore */ }
      setLoading(false);
    })();
  }, [api]);

  if (loading) return <div className="flex items-center justify-center h-64"><Loader2 className="animate-spin text-[#007AFF]" size={24} /></div>;
  if (!stats) return <p className="text-[#71717A]">Failed to load dashboard</p>;

  const maxTactic = Math.max(...Object.values(stats.tactic_distribution || {}), 1);
  const maxTtp = Math.max(...(stats.top_ttps || []).map(t => t.count), 1);
  const totalIocs = Object.values(stats.ioc_counts || {}).reduce((a, b) => a + b, 0);

  return (
    <div data-testid="dashboard-page">
      <div className="flex items-center justify-between mb-8">
        <div>
          <h1 className="font-outfit text-2xl font-semibold text-white">Dashboard</h1>
          <p className="text-[#71717A] text-sm font-ibm mt-0.5">Aggregate threat intelligence overview</p>
        </div>
        <Link to="/app" data-testid="new-analysis-from-dashboard" className="bg-[#007AFF] text-white px-4 py-2 rounded-sm text-sm font-ibm hover:bg-[#0066D6] transition-colors flex items-center gap-2">
          New Analysis <ArrowRight size={14} />
        </Link>
      </div>

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 mb-8">
        <StatCard icon={BarChart3} label="Analyses" value={stats.total_analyses} color="#007AFF" />
        <StatCard icon={Brain} label="Hypotheses" value={stats.total_hypotheses} color="#FFCC00" sub={`${stats.validated_hypotheses} validated`} />
        <StatCard icon={Code} label="Queries" value={stats.total_queries} color="#00F0FF" sub="Across 4 platforms" />
        <StatCard icon={TrendingUp} label="Avg LLM Score" value={stats.avg_llm_score > 0 ? stats.avg_llm_score.toFixed(2) : 'N/A'} color="#32D74B" sub={stats.avg_llm_score > 0 ? `From ${stats.validated_hypotheses} validations` : 'No validations yet'} />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4 mb-8">
        <div className="bg-[#111111] border border-[#27272A] p-4 rounded-sm">
          <h3 className="font-outfit text-sm font-medium text-white mb-4 flex items-center gap-2"><Target size={14} className="text-[#007AFF]" /> Top TTPs</h3>
          {(stats.top_ttps || []).length > 0 ? (
            <div className="space-y-1">
              {stats.top_ttps.map(t => (
                <BarItem key={t.id} label={`${t.id} ${t.name}`} value={t.count} max={maxTtp} color="#007AFF" />
              ))}
            </div>
          ) : (
            <p className="text-xs text-[#71717A] font-ibm">No TTPs detected yet</p>
          )}
        </div>

        <div className="bg-[#111111] border border-[#27272A] p-4 rounded-sm">
          <h3 className="font-outfit text-sm font-medium text-white mb-4 flex items-center gap-2"><Shield size={14} className="text-[#FFCC00]" /> Tactic Distribution</h3>
          {Object.keys(stats.tactic_distribution || {}).length > 0 ? (
            <div className="space-y-1">
              {Object.entries(stats.tactic_distribution).sort((a, b) => b[1] - a[1]).map(([tactic, count]) => (
                <BarItem key={tactic} label={tactic} value={count} max={maxTactic} color={TACTIC_COLORS[tactic] || '#007AFF'} />
              ))}
            </div>
          ) : (
            <p className="text-xs text-[#71717A] font-ibm">No data yet</p>
          )}
        </div>

        <div className="bg-[#111111] border border-[#27272A] p-4 rounded-sm">
          <h3 className="font-outfit text-sm font-medium text-white mb-4 flex items-center gap-2"><CheckCircle size={14} className="text-[#32D74B]" /> Confidence Breakdown</h3>
          <div className="space-y-3 mb-6">
            {[['High', '#32D74B'], ['Medium', '#FFCC00'], ['Low', '#FF3B30']].map(([level, color]) => {
              const count = stats.confidence_distribution?.[level] || 0;
              const total = stats.total_hypotheses || 1;
              return (
                <div key={level}>
                  <div className="flex items-center justify-between mb-1">
                    <span className="text-xs font-mono uppercase" style={{ color }}>{level}</span>
                    <span className="text-[10px] font-mono text-[#71717A]">{count} ({Math.round(count / total * 100)}%)</span>
                  </div>
                  <div className="h-2 bg-[#27272A] rounded-full overflow-hidden">
                    <div className="h-full rounded-full transition-all duration-500" style={{ width: `${(count / total) * 100}%`, backgroundColor: color }} />
                  </div>
                </div>
              );
            })}
          </div>

          <h4 className="text-[10px] font-mono text-[#71717A] uppercase tracking-wider mb-2">Platform Queries</h4>
          <div className="grid grid-cols-2 gap-2">
            {Object.entries(stats.platform_distribution || {}).map(([p, count]) => (
              <div key={p} className="bg-[#0A0A0A] border border-[#18181B] px-2 py-1.5 rounded-sm text-center">
                <span className="block text-sm font-outfit font-semibold text-white">{count}</span>
                <span className="text-[9px] font-mono text-[#71717A] uppercase">{p}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="bg-[#111111] border border-[#27272A] p-4 rounded-sm">
          <h3 className="font-outfit text-sm font-medium text-white mb-3 flex items-center gap-2"><AlertTriangle size={14} className="text-[#FF9500]" /> IOC Summary</h3>
          {totalIocs > 0 ? (
            <div className="flex flex-wrap gap-2">
              {Object.entries(stats.ioc_counts || {}).map(([type, count]) => (
                <div key={type} className="bg-[#161616] border border-[#27272A] px-3 py-1.5 rounded-sm">
                  <span className="text-xs font-mono text-[#FF9500] uppercase">{type}</span>
                  <span className="text-xs text-white ml-2 font-outfit font-semibold">{count}</span>
                </div>
              ))}
            </div>
          ) : <p className="text-xs text-[#71717A] font-ibm">No IOCs detected</p>}

          {((stats.entities?.malware_tool?.length || 0) > 0 || (stats.entities?.threat_actor?.length || 0) > 0) && (
            <div className="mt-4 pt-3 border-t border-[#18181B]">
              {(stats.entities?.malware_tool || []).length > 0 && (
                <div className="mb-2">
                  <span className="text-[10px] font-mono text-[#71717A] uppercase tracking-wider">Malware & Tools</span>
                  <div className="flex flex-wrap gap-1 mt-1">
                    {stats.entities.malware_tool.map((e, i) => (
                      <span key={i} className="bg-[#AF52DE]/10 border border-[#AF52DE]/20 text-[#AF52DE] px-2 py-0.5 rounded-sm text-[10px] font-mono">{e}</span>
                    ))}
                  </div>
                </div>
              )}
              {(stats.entities?.threat_actor || []).length > 0 && (
                <div>
                  <span className="text-[10px] font-mono text-[#71717A] uppercase tracking-wider">Threat Actors</span>
                  <div className="flex flex-wrap gap-1 mt-1">
                    {stats.entities.threat_actor.map((e, i) => (
                      <span key={i} className="bg-[#FF3B30]/10 border border-[#FF3B30]/20 text-[#FF3B30] px-2 py-0.5 rounded-sm text-[10px] font-mono">{e}</span>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>

        <div className="bg-[#111111] border border-[#27272A] p-4 rounded-sm">
          <h3 className="font-outfit text-sm font-medium text-white mb-3 flex items-center gap-2"><FileSearch size={14} className="text-[#5AC8FA]" /> Recent Analyses</h3>
          {(stats.recent_analyses || []).length > 0 ? (
            <div className="space-y-2">
              {stats.recent_analyses.map(a => (
                <Link key={a.id} to={`/app/analysis/${a.id}`} data-testid={`recent-${a.id}`}
                  className="block bg-[#0A0A0A] border border-[#18181B] p-3 rounded-sm hover:border-[#3F3F46] transition-colors">
                  <p className="text-xs text-white font-ibm truncate">{a.title}</p>
                  <div className="flex items-center gap-3 mt-1">
                    <span className="text-[9px] font-mono text-[#71717A]">{new Date(a.created_at).toLocaleDateString()}</span>
                    <span className="text-[9px] font-mono text-[#00F0FF]">{a.ttp_count} TTPs</span>
                    <span className="text-[9px] font-mono text-[#FFCC00]">{a.hyp_count} hyps</span>
                    <span className="text-[9px] font-mono text-[#007AFF]">{a.query_count} queries</span>
                  </div>
                </Link>
              ))}
            </div>
          ) : (
            <div className="text-center py-6">
              <p className="text-xs text-[#71717A] font-ibm mb-3">No analyses yet</p>
              <Link to="/app" className="text-[#007AFF] text-xs font-ibm hover:underline">Run your first analysis</Link>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
