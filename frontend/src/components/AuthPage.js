import React, { useState } from 'react';
import { useAuth } from '@/contexts/AuthContext';
import { Shield, Eye, EyeOff, ArrowRight } from 'lucide-react';

export default function AuthPage() {
  const { login, register } = useAuth();
  const [mode, setMode] = useState('login');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [name, setName] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const [showPw, setShowPw] = useState(false);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    const res = mode === 'login'
      ? await login(email, password)
      : await register(email, password, name);
    if (!res.success) setError(res.error);
    setLoading(false);
  };

  return (
    <div className="min-h-screen flex" data-testid="auth-page">
      <div className="hidden lg:flex lg:w-1/2 relative overflow-hidden">
        <div className="absolute inset-0 bg-[#050505]">
          <img
            src="https://images.unsplash.com/photo-1759661881353-5b9cc55e1cf4?crop=entropy&cs=srgb&fm=jpg&ixid=M3w4NjA2ODl8MHwxfHNlYXJjaHwxfHxkYXJrJTIwY3liZXIlMjBzZWN1cml0eSUyMGFic3RyYWN0JTIwYmFja2dyb3VuZHxlbnwwfHx8fDE3NzYwNzMyMjF8MA&ixlib=rb-4.1.0&q=85"
            alt=""
            className="w-full h-full object-cover opacity-40"
          />
          <div className="absolute inset-0 bg-gradient-to-r from-[#050505] via-transparent to-[#050505]/80" />
        </div>
        <div className="relative z-10 flex flex-col justify-end p-12 pb-16">
          <div className="flex items-center gap-3 mb-6">
            <Shield size={28} className="text-[#007AFF]" />
            <span className="font-outfit text-2xl font-semibold tracking-tight text-white">TH-Agent v3</span>
          </div>
          <p className="text-[#A1A1AA] text-lg leading-relaxed max-w-md font-ibm">
            Unified Behavioral Threat Hunting Pipeline. NLP-powered TTP mapping, multi-platform query generation, and LLM-validated hypotheses.
          </p>
        </div>
      </div>

      <div className="flex-1 flex items-center justify-center bg-[#050505] p-8">
        <div className="w-full max-w-sm">
          <div className="lg:hidden flex items-center gap-3 mb-10">
            <Shield size={24} className="text-[#007AFF]" />
            <span className="font-outfit text-xl font-semibold text-white">TH-Agent v3</span>
          </div>

          <h1 className="font-outfit text-2xl font-semibold text-white mb-2">
            {mode === 'login' ? 'Sign in' : 'Create account'}
          </h1>
          <p className="text-[#71717A] text-sm mb-8 font-ibm">
            {mode === 'login' ? 'Enter your credentials to continue' : 'Set up your threat hunting workspace'}
          </p>

          <form onSubmit={handleSubmit} className="space-y-4">
            {mode === 'register' && (
              <div>
                <label className="block text-xs text-[#A1A1AA] mb-1.5 font-ibm uppercase tracking-wider">Name</label>
                <input
                  data-testid="auth-name-input"
                  type="text"
                  value={name}
                  onChange={e => setName(e.target.value)}
                  className="w-full bg-[#050505] border border-[#27272A] text-white px-3 py-2.5 rounded-sm font-mono text-sm focus:border-[#007AFF] focus:ring-1 focus:ring-[#007AFF] outline-none transition-colors"
                  placeholder="Your name"
                />
              </div>
            )}
            <div>
              <label className="block text-xs text-[#A1A1AA] mb-1.5 font-ibm uppercase tracking-wider">Email</label>
              <input
                data-testid="auth-email-input"
                type="email"
                value={email}
                onChange={e => setEmail(e.target.value)}
                className="w-full bg-[#050505] border border-[#27272A] text-white px-3 py-2.5 rounded-sm font-mono text-sm focus:border-[#007AFF] focus:ring-1 focus:ring-[#007AFF] outline-none transition-colors"
                placeholder="you@example.com"
                required
              />
            </div>
            <div>
              <label className="block text-xs text-[#A1A1AA] mb-1.5 font-ibm uppercase tracking-wider">Password</label>
              <div className="relative">
                <input
                  data-testid="auth-password-input"
                  type={showPw ? 'text' : 'password'}
                  value={password}
                  onChange={e => setPassword(e.target.value)}
                  className="w-full bg-[#050505] border border-[#27272A] text-white px-3 py-2.5 rounded-sm font-mono text-sm focus:border-[#007AFF] focus:ring-1 focus:ring-[#007AFF] outline-none transition-colors pr-10"
                  placeholder="Min 6 characters"
                  required
                  minLength={6}
                />
                <button type="button" onClick={() => setShowPw(!showPw)} className="absolute right-3 top-1/2 -translate-y-1/2 text-[#71717A] hover:text-white">
                  {showPw ? <EyeOff size={16} /> : <Eye size={16} />}
                </button>
              </div>
            </div>

            {error && <p data-testid="auth-error" className="text-[#FF3B30] text-sm font-ibm">{error}</p>}

            <button
              data-testid="auth-submit-button"
              type="submit"
              disabled={loading}
              className="w-full bg-[#007AFF] text-white font-ibm font-medium py-2.5 rounded-sm hover:bg-[#0066D6] transition-colors disabled:opacity-50 flex items-center justify-center gap-2"
            >
              {loading ? 'Please wait...' : mode === 'login' ? 'Sign In' : 'Create Account'}
              {!loading && <ArrowRight size={16} />}
            </button>
          </form>

          <p className="mt-6 text-center text-sm text-[#71717A] font-ibm">
            {mode === 'login' ? "Don't have an account?" : 'Already have an account?'}{' '}
            <button
              data-testid="auth-toggle-mode"
              onClick={() => { setMode(mode === 'login' ? 'register' : 'login'); setError(''); }}
              className="text-[#007AFF] hover:underline"
            >
              {mode === 'login' ? 'Sign up' : 'Sign in'}
            </button>
          </p>
        </div>
      </div>
    </div>
  );
}
