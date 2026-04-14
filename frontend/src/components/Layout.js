import React, { useState } from 'react';
import { NavLink, Outlet, useNavigate } from 'react-router-dom';
import { useAuth } from '@/contexts/AuthContext';
import {
  Shield, Plus, History, Lightbulb, Code, Settings, LogOut,
  ChevronDown, Menu, X, LayoutDashboard
} from 'lucide-react';

const platforms = [
  { key: 'sigma', label: 'Sigma' },
  { key: 'kql', label: 'KQL / MDE' },
  { key: 'crowdstrike', label: 'CrowdStrike' },
  { key: 'sentinelone', label: 'SentinelOne' },
  { key: 'google_secops', label: 'Google SecOps' },
  { key: 'paloalto_xql', label: 'Palo Alto XQL' },
];

function NavItem({ to, icon: Icon, label, end }) {
  return (
    <NavLink
      to={to}
      end={end}
      className={({ isActive }) =>
        `flex items-center gap-3 px-3 py-2 text-sm font-ibm rounded-sm transition-colors ${
          isActive ? 'bg-[#111111] text-white border-l-2 border-[#007AFF]' : 'text-[#A1A1AA] hover:text-white hover:bg-[#111111]'
        }`
      }
    >
      <Icon size={16} />
      <span>{label}</span>
    </NavLink>
  );
}

export default function Layout() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const [queryOpen, setQueryOpen] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);

  const handleLogout = async () => {
    await logout();
    navigate('/');
  };

  const sidebar = (
    <div className="flex flex-col h-full">
      <div className="p-4 border-b border-[#27272A]">
        <div className="flex items-center gap-2">
          <Shield size={20} className="text-[#007AFF]" />
          <span className="font-outfit text-base font-semibold text-white tracking-tight">TH-Agent v3</span>
        </div>
      </div>

      <nav className="flex-1 p-3 space-y-1 overflow-y-auto">
        <NavItem to="/app" icon={LayoutDashboard} label="Dashboard" end />
        <NavItem to="/app/new" icon={Plus} label="New Analysis" />
        <NavItem to="/app/history" icon={History} label="History" />
        <NavItem to="/app/hypotheses" icon={Lightbulb} label="Hypotheses" />

        <div>
          <button
            data-testid="nav-queries-toggle"
            onClick={() => setQueryOpen(!queryOpen)}
            className="flex items-center justify-between w-full px-3 py-2 text-sm font-ibm text-[#A1A1AA] hover:text-white hover:bg-[#111111] rounded-sm transition-colors"
          >
            <span className="flex items-center gap-3"><Code size={16} /> Queries</span>
            <ChevronDown size={14} className={`transition-transform ${queryOpen ? 'rotate-180' : ''}`} />
          </button>
          {queryOpen && (
            <div className="ml-6 mt-1 space-y-0.5">
              <NavLink
                to="/app/queries"
                end
                className={({ isActive }) =>
                  `block px-3 py-1.5 text-xs font-mono rounded-sm transition-colors ${isActive ? 'text-[#007AFF] bg-[#111111]' : 'text-[#71717A] hover:text-white'}`
                }
              >
                All Platforms
              </NavLink>
              {platforms.map(p => (
                <NavLink
                  key={p.key}
                  to={`/app/queries/${p.key}`}
                  className={({ isActive }) =>
                    `block px-3 py-1.5 text-xs font-mono rounded-sm transition-colors ${isActive ? 'text-[#007AFF] bg-[#111111]' : 'text-[#71717A] hover:text-white'}`
                  }
                >
                  {p.label}
                </NavLink>
              ))}
            </div>
          )}
        </div>

        <NavItem to="/app/settings" icon={Settings} label="Settings" />
      </nav>

      <div className="p-3 border-t border-[#27272A]">
        <div className="flex items-center justify-between px-3 py-2">
          <div className="min-w-0">
            <p className="text-xs text-white font-ibm truncate">{user?.name || user?.email}</p>
            <p className="text-[10px] text-[#71717A] font-mono truncate">{user?.email}</p>
          </div>
          <button data-testid="logout-button" onClick={handleLogout} className="text-[#71717A] hover:text-[#FF3B30] transition-colors flex-shrink-0 ml-2">
            <LogOut size={16} />
          </button>
        </div>
      </div>
    </div>
  );

  return (
    <div className="flex h-screen bg-[#050505] overflow-hidden">
      <aside className="hidden lg:block w-56 border-r border-[#27272A] bg-[#050505] flex-shrink-0">
        {sidebar}
      </aside>

      {mobileOpen && (
        <div className="lg:hidden fixed inset-0 z-50 flex">
          <div className="w-56 bg-[#050505] border-r border-[#27272A] h-full" onClick={e => e.stopPropagation()}>
            {sidebar}
          </div>
          <div className="flex-1 bg-black/50" onClick={() => setMobileOpen(false)} />
        </div>
      )}

      <div className="flex-1 flex flex-col min-w-0">
        <header className="lg:hidden flex items-center justify-between px-4 py-3 border-b border-[#27272A] bg-[#050505]/80 backdrop-blur-md">
          <div className="flex items-center gap-2">
            <Shield size={18} className="text-[#007AFF]" />
            <span className="font-outfit text-sm font-semibold text-white">TH-Agent</span>
          </div>
          <button onClick={() => setMobileOpen(!mobileOpen)} className="text-white">
            {mobileOpen ? <X size={20} /> : <Menu size={20} />}
          </button>
        </header>

        <main className="flex-1 overflow-y-auto p-6">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
