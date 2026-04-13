import React, { useState, useRef } from 'react';
import { useNavigate } from 'react-router-dom';
import { useAuth } from '@/contexts/AuthContext';
import { Globe, FileText, Loader2, ArrowRight, AlertCircle, ImageIcon, Upload } from 'lucide-react';

export default function NewAnalysis() {
  const { api } = useAuth();
  const navigate = useNavigate();
  const [tab, setTab] = useState('text');
  const [text, setText] = useState('');
  const [title, setTitle] = useState('');
  const [url, setUrl] = useState('');
  const [loading, setLoading] = useState(false);
  const [fetchLoading, setFetchLoading] = useState(false);
  const [ocrLoading, setOcrLoading] = useState(false);
  const [error, setError] = useState('');
  const [ocrFile, setOcrFile] = useState(null);
  const fileRef = useRef(null);

  const handleFetchURL = async () => {
    if (!url.trim()) return;
    setFetchLoading(true);
    setError('');
    try {
      const { data } = await api.post('/analysis/ingest-url', { url: url.trim() }, { timeout: 90000 });
      setText(data.text);
      setTitle(data.title);
      setTab('text');
    } catch (e) {
      if (e.code === 'ECONNABORTED' || e.message?.includes('timeout')) {
        setError('Request timed out. The site may be slow — try again or paste the text manually.');
      } else {
        const detail = e.response?.data?.detail || e.message || '';
        const status = e.response?.status;
        if (status === 403 || detail.includes('403')) {
          setError('This site is blocking automated access (403 Forbidden). Please copy the article text and paste it in the "Paste Text" tab instead.');
        } else if (detail.includes('CAPTCHA') || detail.includes('bot protection')) {
          setError(detail);
        } else {
          setError(detail || 'Failed to fetch URL. Check the URL and try again.');
        }
      }
    }
    setFetchLoading(false);
  };

  const handleOCR = async () => {
    if (!ocrFile) return;
    setOcrLoading(true);
    setError('');
    try {
      const formData = new FormData();
      formData.append('file', ocrFile);
      const { data } = await api.post('/analysis/ocr', formData, { headers: { 'Content-Type': 'multipart/form-data' } });
      setText(prev => prev ? prev + '\n\n' + data.text : data.text);
      if (!title) setTitle(`OCR: ${ocrFile.name}`);
      setTab('text');
      setOcrFile(null);
    } catch (e) {
      setError(e.response?.data?.detail || 'OCR extraction failed');
    }
    setOcrLoading(false);
  };

  const handleAnalyze = async () => {
    if (!text.trim()) return;
    setLoading(true);
    setError('');
    try {
      const { data } = await api.post('/analysis/run', {
        text: text.trim(),
        title: title.trim() || 'Manual Input',
        source_type: url ? 'url' : 'manual',
        source_url: url || null,
      });
      navigate(`/app/analysis/${data.id}`);
    } catch (e) {
      setError(e.response?.data?.detail || 'Analysis failed');
    }
    setLoading(false);
  };

  return (
    <div className="max-w-4xl" data-testid="new-analysis-page">
      <h1 className="font-outfit text-2xl font-semibold text-white mb-1">New Analysis</h1>
      <p className="text-[#71717A] text-sm font-ibm mb-8">Ingest a threat intelligence article for behavioral analysis</p>

      <div className="flex gap-2 mb-6">
        <button
          data-testid="tab-text"
          onClick={() => setTab('text')}
          className={`px-4 py-2 text-sm font-ibm rounded-sm transition-colors flex items-center gap-2 ${tab === 'text' ? 'bg-[#111111] text-white border border-[#3F3F46]' : 'text-[#A1A1AA] hover:text-white border border-transparent'}`}
        >
          <FileText size={14} /> Paste Text
        </button>
        <button
          data-testid="tab-url"
          onClick={() => setTab('url')}
          className={`px-4 py-2 text-sm font-ibm rounded-sm transition-colors flex items-center gap-2 ${tab === 'url' ? 'bg-[#111111] text-white border border-[#3F3F46]' : 'text-[#A1A1AA] hover:text-white border border-transparent'}`}
        >
          <Globe size={14} /> Fetch URL
        </button>
        <button
          data-testid="tab-ocr"
          onClick={() => setTab('ocr')}
          className={`px-4 py-2 text-sm font-ibm rounded-sm transition-colors flex items-center gap-2 ${tab === 'ocr' ? 'bg-[#111111] text-white border border-[#3F3F46]' : 'text-[#A1A1AA] hover:text-white border border-transparent'}`}
        >
          <ImageIcon size={14} /> Image OCR
        </button>
      </div>

      {tab === 'url' && (
        <div className="mb-6 space-y-3">
          <div className="flex gap-2">
            <input
              data-testid="url-input"
              value={url}
              onChange={e => setUrl(e.target.value)}
              placeholder="https://example.com/threat-report"
              className="flex-1 bg-[#050505] border border-[#27272A] text-white px-3 py-2.5 rounded-sm font-mono text-sm focus:border-[#007AFF] focus:ring-1 focus:ring-[#007AFF] outline-none transition-colors"
            />
            <button
              data-testid="fetch-url-button"
              onClick={handleFetchURL}
              disabled={fetchLoading || !url.trim()}
              className="bg-[#007AFF] text-white px-4 py-2.5 rounded-sm font-ibm text-sm hover:bg-[#0066D6] transition-colors disabled:opacity-50 flex items-center gap-2 whitespace-nowrap"
            >
              {fetchLoading ? <Loader2 size={14} className="animate-spin" /> : <Globe size={14} />}
              Fetch
            </button>
          </div>
        </div>
      )}

      {tab === 'ocr' && (
        <div className="mb-6 space-y-3">
          <div
            onClick={() => fileRef.current?.click()}
            onDragOver={e => { e.preventDefault(); e.stopPropagation(); }}
            onDrop={e => { e.preventDefault(); e.stopPropagation(); const f = e.dataTransfer.files[0]; if (f && f.type.startsWith('image/')) setOcrFile(f); }}
            className="border-2 border-dashed border-[#27272A] hover:border-[#3F3F46] rounded-sm p-8 text-center cursor-pointer transition-colors bg-[#0A0A0A]"
            data-testid="ocr-dropzone"
          >
            <Upload size={24} className="mx-auto text-[#71717A] mb-3" />
            <p className="text-sm text-[#A1A1AA] font-ibm mb-1">
              {ocrFile ? ocrFile.name : 'Drop a screenshot or click to upload'}
            </p>
            <p className="text-[10px] text-[#71717A] font-mono">PNG, JPG, JPEG supported</p>
            <input
              ref={fileRef}
              type="file"
              accept="image/*"
              className="hidden"
              data-testid="ocr-file-input"
              onChange={e => { if (e.target.files[0]) setOcrFile(e.target.files[0]); }}
            />
          </div>
          {ocrFile && (
            <button
              data-testid="ocr-extract-button"
              onClick={handleOCR}
              disabled={ocrLoading}
              className="bg-[#007AFF] text-white px-4 py-2.5 rounded-sm font-ibm text-sm hover:bg-[#0066D6] transition-colors disabled:opacity-50 flex items-center gap-2"
            >
              {ocrLoading ? <Loader2 size={14} className="animate-spin" /> : <ImageIcon size={14} />}
              {ocrLoading ? 'Extracting text...' : 'Extract Text from Image'}
            </button>
          )}
        </div>
      )}

      <div className="space-y-3 mb-6">
        <input
          data-testid="title-input"
          value={title}
          onChange={e => setTitle(e.target.value)}
          placeholder="Article title (optional)"
          className="w-full bg-[#050505] border border-[#27272A] text-white px-3 py-2.5 rounded-sm font-ibm text-sm focus:border-[#007AFF] focus:ring-1 focus:ring-[#007AFF] outline-none transition-colors"
        />
        <textarea
          data-testid="text-input"
          value={text}
          onChange={e => setText(e.target.value)}
          placeholder="Paste threat intelligence article text here...&#10;&#10;Example: LockBit ransomware operators used PowerShell to download Cobalt Strike beacons. They leveraged encoded commands to bypass AMSI and disabled Windows Defender using Set-MpPreference..."
          rows={14}
          className="w-full bg-[#0A0A0A] border border-[#27272A] text-[#00F0FF] px-4 py-3 rounded-sm font-mono text-sm focus:border-[#007AFF] focus:ring-1 focus:ring-[#007AFF] outline-none transition-colors resize-y leading-relaxed"
        />
        <div className="flex items-center justify-between">
          <span className="text-xs text-[#71717A] font-mono">{text.length} chars</span>
        </div>
      </div>

      {error && (
        <div className="mb-4 flex items-center gap-2 text-[#FF3B30] text-sm font-ibm bg-[#FF3B30]/5 border border-[#FF3B30]/20 px-3 py-2 rounded-sm">
          <AlertCircle size={14} /> {error}
        </div>
      )}

      <button
        data-testid="analyze-button"
        onClick={handleAnalyze}
        disabled={loading || !text.trim()}
        className="bg-[#007AFF] text-white px-6 py-3 rounded-sm font-ibm font-medium hover:bg-[#0066D6] transition-colors disabled:opacity-50 flex items-center gap-2"
      >
        {loading ? <Loader2 size={16} className="animate-spin" /> : <ArrowRight size={16} />}
        {loading ? 'Generating with AI...' : 'Run Analysis'}
      </button>
    </div>
  );
}
