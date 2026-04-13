import React, { useState, useEffect } from 'react';
import { useAuth } from '@/contexts/AuthContext';
import { Settings as SettingsIcon, Save, Loader2, Check } from 'lucide-react';

export default function SettingsPage() {
  const { api } = useAuth();
  const [settings, setSettings] = useState({ provider: 'openai', openrouter_key: '', openrouter_model: 'openai/gpt-oss-120b:free' });
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [saved, setSaved] = useState(false);

  useEffect(() => {
    (async () => {
      try {
        const { data } = await api.get('/settings');
        setSettings(data);
      } catch { /* ignore */ }
      setLoading(false);
    })();
  }, [api]);

  const handleSave = async () => {
    setSaving(true);
    try {
      await api.put('/settings', settings);
      setSaved(true);
      setTimeout(() => setSaved(false), 2000);
    } catch { /* ignore */ }
    setSaving(false);
  };

  if (loading) return <div className="flex items-center justify-center h-64"><Loader2 className="animate-spin text-[#007AFF]" size={24} /></div>;

  return (
    <div className="max-w-xl" data-testid="settings-page">
      <h1 className="font-outfit text-2xl font-semibold text-white mb-1">Settings</h1>
      <p className="text-[#71717A] text-sm font-ibm mb-8">Configure LLM provider for hypothesis validation</p>

      <div className="bg-[#111111] border border-[#27272A] p-6 rounded-sm space-y-6">
        <div>
          <label className="block text-xs text-[#A1A1AA] mb-2 font-ibm uppercase tracking-wider">LLM Provider</label>
          <div className="flex gap-3">
            {['openai', 'openrouter'].map(p => (
              <button
                key={p}
                data-testid={`provider-${p}`}
                onClick={() => setSettings({ ...settings, provider: p })}
                className={`px-4 py-2 rounded-sm text-sm font-ibm border transition-colors ${settings.provider === p ? 'bg-[#007AFF] text-white border-[#007AFF]' : 'bg-transparent text-[#A1A1AA] border-[#27272A] hover:border-[#3F3F46]'}`}
              >
                {p === 'openai' ? 'OpenAI (GPT-4o)' : 'OpenRouter'}
              </button>
            ))}
          </div>
          <p className="text-[10px] text-[#71717A] mt-2 font-ibm">
            {settings.provider === 'openai' ? 'Uses Emergent LLM key (pre-configured, no setup needed)' : 'Requires your OpenRouter API key'}
          </p>
        </div>

        {settings.provider === 'openrouter' && (
          <>
            <div>
              <label className="block text-xs text-[#A1A1AA] mb-1.5 font-ibm uppercase tracking-wider">OpenRouter API Key</label>
              <input
                data-testid="openrouter-key-input"
                value={settings.openrouter_key || ''}
                onChange={e => setSettings({ ...settings, openrouter_key: e.target.value })}
                placeholder="sk-or-v1-..."
                className="w-full bg-[#050505] border border-[#27272A] text-white px-3 py-2.5 rounded-sm font-mono text-sm focus:border-[#007AFF] outline-none"
              />
              <p className="text-[10px] text-[#71717A] mt-1 font-ibm">Get your key at openrouter.ai/keys</p>
            </div>
            <div>
              <label className="block text-xs text-[#A1A1AA] mb-1.5 font-ibm uppercase tracking-wider">Model</label>
              <input
                data-testid="openrouter-model-input"
                value={settings.openrouter_model || ''}
                onChange={e => setSettings({ ...settings, openrouter_model: e.target.value })}
                placeholder="openai/gpt-oss-120b:free"
                className="w-full bg-[#050505] border border-[#27272A] text-white px-3 py-2.5 rounded-sm font-mono text-sm focus:border-[#007AFF] outline-none"
              />
            </div>
          </>
        )}

        <button
          data-testid="save-settings"
          onClick={handleSave}
          disabled={saving}
          className="bg-[#007AFF] text-white px-5 py-2.5 rounded-sm font-ibm text-sm hover:bg-[#0066D6] transition-colors disabled:opacity-50 flex items-center gap-2"
        >
          {saving ? <Loader2 size={14} className="animate-spin" /> : saved ? <Check size={14} /> : <Save size={14} />}
          {saving ? 'Saving...' : saved ? 'Saved!' : 'Save Settings'}
        </button>
      </div>

      <div className="mt-8 bg-[#111111] border border-[#27272A] p-6 rounded-sm">
        <h3 className="font-outfit text-sm font-medium text-white mb-3 flex items-center gap-2"><SettingsIcon size={14} className="text-[#007AFF]" /> About TH-Agent v3</h3>
        <div className="space-y-2 text-xs text-[#71717A] font-ibm">
          <p>Unified Behavioral Threat Hunting Pipeline</p>
          <p>NLP Engine: TF-IDF TTP mapping, behavioral anchors, IOC extraction, entity recognition</p>
          <p>Platforms: Sigma, KQL/MDE, CrowdStrike LogScale, SentinelOne Power Query</p>
          <p>LLM Validation: OpenAI GPT-4o + OpenRouter</p>
        </div>
      </div>
    </div>
  );
}
