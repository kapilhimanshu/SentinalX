import React, { useState, useEffect, useMemo } from 'react';
import {
  Shield,
  LayoutDashboard,
  Sparkles,
  Laptop,
  Bot,
  Zap,
  FlaskConical,
  FileCheck2,
  CreditCard,
  Users,
  Bell,
  LogOut,
  Menu,
  X,
  KeyRound,
} from 'lucide-react';
import { useAuth } from './context/AuthContext.jsx';
import { apiFetch } from './lib/api.js';
import LandingAuthPage from './pages/LandingAuthPage.jsx';
import CommandCenter from './pages/CommandCenter.jsx';
import AssistantXPage from './pages/AssistantXPage.jsx';
import DevicesEDRPage from './pages/DevicesEDRPage.jsx';
import AgentsPassportPage from './pages/AgentsPassportPage.jsx';
import ActionFirewallPage from './pages/ActionFirewallPage.jsx';
import FutureLabPage from './pages/FutureLabPage.jsx';
import AuditPrivacyPage from './pages/AuditPrivacyPage.jsx';
import BillingRazorpayPage from './pages/BillingRazorpayPage.jsx';
import TeamUsersPage from './pages/TeamUsersPage.jsx';
import NotificationsTriggersPage from './pages/NotificationsTriggersPage.jsx';

const ALL_NAV_ITEMS = [
  { id: 'command', label: 'Command', fullLabel: 'Command Center', icon: LayoutDashboard, roles: ['SUPER_ADMIN', 'OWNER', 'SECURITY_ADMIN', 'ANALYST'] },
  { id: 'alerts', label: 'Alerts', fullLabel: 'Alerts & Triggers', userLabel: 'My Alerts', icon: Bell, roles: ['SUPER_ADMIN', 'OWNER', 'SECURITY_ADMIN', 'ANALYST', 'USER'] },
  { id: 'assistant', label: 'Assistant X', fullLabel: 'Assistant "X" AI', icon: Sparkles, roles: ['SUPER_ADMIN', 'OWNER', 'SECURITY_ADMIN', 'ANALYST', 'USER'] },
  { id: 'devices', label: 'Devices', fullLabel: 'Device EDR', userLabel: 'My Devices', icon: Laptop, roles: ['SUPER_ADMIN', 'OWNER', 'SECURITY_ADMIN', 'ANALYST', 'USER'] },
  { id: 'agents', label: 'AI Agents', fullLabel: 'AI Agents & Passports', icon: Bot, roles: ['SUPER_ADMIN', 'OWNER', 'SECURITY_ADMIN', 'ANALYST'] },
  { id: 'actions', label: 'Firewall', fullLabel: 'Action Engine & MCP', icon: Zap, roles: ['SUPER_ADMIN', 'OWNER', 'SECURITY_ADMIN', 'ANALYST'] },
  { id: 'future', label: 'Future Lab', fullLabel: 'Attack Paths & Twin', icon: FlaskConical, roles: ['SUPER_ADMIN', 'OWNER', 'SECURITY_ADMIN', 'ANALYST'] },
  { id: 'team', label: 'Users', fullLabel: 'Team & Licenses', icon: Users, roles: ['SUPER_ADMIN', 'OWNER', 'SECURITY_ADMIN'] },
  { id: 'audit', label: 'Privacy', fullLabel: 'Audit, Privacy & Crypto', userLabel: 'My Privacy & MFA', icon: FileCheck2, roles: ['SUPER_ADMIN', 'OWNER', 'SECURITY_ADMIN', 'ANALYST', 'USER'] },
  // Billing is STRICTLY hidden from standard USER and ANALYST accounts
  { id: 'billing', label: 'Billing', fullLabel: 'Razorpay ($2/Lic)', icon: CreditCard, roles: ['SUPER_ADMIN', 'OWNER', 'SECURITY_ADMIN'] },
];

export default function App() {
  const { user, loading, logout, changePassword } = useAuth();
  const [activeTab, setActiveTab] = useState('command');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [unreadAlerts, setUnreadAlerts] = useState(0);
  const [newPassword, setNewPassword] = useState('');
  const [pwdErr, setPwdErr] = useState('');
  const [pwdSaving, setPwdSaving] = useState(false);

  const canViewBilling = ['SUPER_ADMIN', 'OWNER', 'SECURITY_ADMIN'].includes(user?.role);

  const visibleNav = useMemo(() => {
    if (!user) return [];
    return ALL_NAV_ITEMS.filter((item) => item.roles.includes(user.role)).map((item) => ({
      ...item,
      displayFullLabel: user.role === 'USER' && item.userLabel ? item.userLabel : item.fullLabel,
    }));
  }, [user]);

  // Set default landing tab per role (End Users land on Assistant "X"; Admins/Analysts land on Command Center)
  useEffect(() => {
    if (!user) return;
    const params = new URLSearchParams(window.location.search);
    const tab = params.get('tab');
    if (tab && visibleNav.some((i) => i.id === tab)) {
      setActiveTab(tab);
    } else if (!visibleNav.some((i) => i.id === activeTab)) {
      setActiveTab(user.role === 'USER' ? 'assistant' : 'command');
    }
  }, [user, visibleNav]);

  // Fetch unread notification badge count
  useEffect(() => {
    if (!user || user.mustChangePassword) return;
    apiFetch('/api/notifications')
      .then((res) => setUnreadAlerts(res.unreadCount || 0))
      .catch(() => {});
  }, [user, activeTab]);

  if (loading) {
    return (
      <div className="min-h-screen bg-[#060B14] flex items-center justify-center">
        <div className="flex flex-col items-center gap-3">
          <div className="w-12 h-12 rounded-2xl bg-cyan-500/15 border border-cyan-500/40 flex items-center justify-center animate-pulse">
            <Shield className="w-6 h-6 text-cyan-400" />
          </div>
          <span className="text-xs font-mono text-slate-400">Initializing SentinalX Zero-Trust Session...</span>
        </div>
      </div>
    );
  }

  if (!user) {
    return <LandingAuthPage />;
  }

  // Mandatory First-Login Password Change Gate for Admin-Provisioned Accounts
  if (user.mustChangePassword) {
    const handleSetPassword = async (e) => {
      e.preventDefault();
      setPwdErr('');
      setPwdSaving(true);
      try {
        await changePassword({ newPassword });
        setNewPassword('');
      } catch (err) {
        setPwdErr(err.message);
      } finally {
        setPwdSaving(false);
      }
    };

    return (
      <div className="min-h-screen sx-grid-bg flex items-center justify-center p-4">
        <form onSubmit={handleSetPassword} className="sx-card-glow rounded-2xl max-w-md w-full p-6 space-y-4">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-xl bg-amber-500/15 border border-amber-500/35 flex items-center justify-center">
              <KeyRound className="w-5 h-5 text-amber-400" />
            </div>
            <div>
              <h1 className="text-base font-extrabold text-white">Set Your Personal Password</h1>
              <p className="text-xs text-slate-400">Your organization admin provisioned this account with a one-time temporary password.</p>
            </div>
          </div>
          {pwdErr && <div className="rounded-lg bg-rose-500/15 border border-rose-500/40 p-2.5 text-xs text-rose-200">{pwdErr}</div>}
          <div>
            <label className="text-xs text-slate-300 block mb-1">New Strong Password (min 10 chars)</label>
            <input
              type="password"
              required
              minLength={10}
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              placeholder="Enter your new personal password"
              className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-cyan-400"
            />
          </div>
          <button
            type="submit"
            disabled={pwdSaving}
            className="w-full py-2.5 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 text-slate-950 font-extrabold text-sm cursor-pointer disabled:opacity-60"
          >
            {pwdSaving ? 'Updating Password...' : 'Save Personal Password & Continue'}
          </button>
        </form>
      </div>
    );
  }

  const renderPage = () => {
    switch (activeTab) {
      case 'alerts': return <NotificationsTriggersPage onUnreadChange={setUnreadAlerts} />;
      case 'assistant': return <AssistantXPage />;
      case 'devices': return <DevicesEDRPage />;
      case 'agents': return <AgentsPassportPage />;
      case 'actions': return <ActionFirewallPage />;
      case 'future': return <FutureLabPage />;
      case 'team': return canViewBilling ? <TeamUsersPage onNavigate={setActiveTab} /> : <AssistantXPage />;
      case 'audit': return <AuditPrivacyPage />;
      case 'billing': return canViewBilling ? <BillingRazorpayPage /> : <AssistantXPage />;
      default: return user.role === 'USER' ? <AssistantXPage /> : <CommandCenter onNavigate={setActiveTab} />;
    }
  };

  const mobileTabs = visibleNav.slice(0, 5);

  return (
    <div className="min-h-screen sx-grid-bg flex flex-col lg:flex-row">
      {/* Desktop Sidebar — Invisible Guardian */}
      <aside className="hidden lg:flex lg:flex-col lg:w-64 lg:fixed lg:inset-y-0 bg-[#070A12]/96 border-r border-[#0066FF]/25 backdrop-blur-xl z-30">
        <div className="h-16 px-4 flex items-center gap-3 border-b border-[#0066FF]/20">
          <img
            src="/sentinalx-logo.png"
            alt="SentinalX"
            className="w-10 h-10 rounded-xl bg-white/95 p-0.5 object-contain shadow-[0_0_16px_rgba(0,240,255,0.3)]"
          />
          <div>
            <div className="font-extrabold text-white tracking-tight leading-none text-base">
              Sentinal<span className="text-[#00F0FF]">X</span>
            </div>
            <div className="text-[10px] font-mono text-[#00F0FF]/85 mt-0.5">Invisible Guardian</div>
          </div>
        </div>

        <nav className="flex-1 p-3 space-y-1 overflow-y-auto">
          {visibleNav.map((item) => {
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                onClick={() => setActiveTab(item.id)}
                className={`w-full flex items-center justify-between gap-2 px-3.5 py-2.5 rounded-xl text-xs font-semibold transition cursor-pointer ${
                  active
                    ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/35'
                    : 'text-slate-400 hover:text-white hover:bg-slate-900/80 border border-transparent'
                }`}
              >
                <span className="flex items-center gap-3">
                  <item.icon className={`w-4 h-4 ${active ? 'text-cyan-400' : 'text-slate-500'}`} />
                  <span>{item.displayFullLabel}</span>
                </span>
                {item.id === 'alerts' && unreadAlerts > 0 && (
                  <span className="px-1.5 py-0.5 rounded-full bg-rose-500 text-white text-[10px] font-mono font-bold">
                    {unreadAlerts}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="p-4 border-t border-slate-800/80 space-y-3">
          <div className="rounded-xl bg-slate-950/90 border border-slate-800 p-3 text-xs">
            <div className="font-bold text-white truncate">{user.fullName}</div>
            <div className="text-[11px] text-slate-400 truncate">{user.organization?.name}</div>
            <div className="mt-2 flex items-center justify-between text-[10px] font-mono">
              <span className="px-2 py-0.5 rounded bg-cyan-500/15 text-cyan-300">{user.role}</span>
              {canViewBilling ? (
                <span className="text-emerald-400">{user.organization?.purchasedLicenses} SEATS</span>
              ) : (
                <span className="text-emerald-400">{user.profileMode}</span>
              )}
            </div>
          </div>
          <button
            onClick={logout}
            className="w-full py-2 rounded-xl bg-slate-900 hover:bg-slate-800 border border-slate-800 text-xs text-slate-300 hover:text-white flex items-center justify-center gap-1.5 cursor-pointer"
          >
            <LogOut className="w-3.5 h-3.5" /> Sign Out
          </button>
        </div>
      </aside>

      {/* Mobile Top Header (iOS / Android Handsets) */}
      <header className="lg:hidden sticky top-0 z-30 h-14 px-4 bg-[#070A12]/96 border-b border-[#0066FF]/25 backdrop-blur-md flex items-center justify-between">
        <div className="flex items-center gap-2.5">
          <img src="/sentinalx-logo.png" alt="SentinalX" className="w-7 h-7 rounded-lg bg-white/95 p-0.5 object-contain" />
          <span className="font-extrabold text-white text-sm">Sentinal<span className="text-[#00F0FF]">X</span></span>
          <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-[#1A1464]/70 text-[#00F0FF] border border-[#00F0FF]/30">{user.role}</span>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={() => setActiveTab('alerts')}
            className="relative p-1.5 rounded-lg bg-slate-900 border border-slate-800 text-slate-300"
          >
            <Bell className="w-4 h-4" />
            {unreadAlerts > 0 && (
              <span className="absolute -top-1 -right-1 w-4 h-4 rounded-full bg-rose-500 text-white text-[9px] font-bold flex items-center justify-center">
                {unreadAlerts}
              </span>
            )}
          </button>
          <button
            onClick={() => setMobileMenuOpen((v) => !v)}
            className="p-1.5 rounded-lg bg-slate-900 border border-slate-800 text-slate-300"
          >
            {mobileMenuOpen ? <X className="w-4 h-4" /> : <Menu className="w-4 h-4" />}
          </button>
        </div>
      </header>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div className="lg:hidden fixed inset-x-0 top-14 z-40 bg-[#070E1B] border-b border-slate-800 p-4 space-y-2 shadow-2xl">
          <div className="grid grid-cols-2 gap-2">
            {visibleNav.map((item) => (
              <button
                key={item.id}
                onClick={() => {
                  setActiveTab(item.id);
                  setMobileMenuOpen(false);
                }}
                className={`flex items-center gap-2 px-3 py-2.5 rounded-xl text-xs font-semibold ${
                  activeTab === item.id ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/35' : 'bg-slate-900 text-slate-300'
                }`}
              >
                <item.icon className="w-4 h-4" />
                {item.label}
              </button>
            ))}
          </div>
          <button
            onClick={logout}
            className="w-full py-2 rounded-xl bg-rose-500/15 text-rose-300 text-xs font-bold flex items-center justify-center gap-1.5"
          >
            <LogOut className="w-3.5 h-3.5" /> Sign Out ({user.email})
          </button>
        </div>
      )}

      {/* Main Workspace Content */}
      <main className="flex-1 lg:pl-64 pb-20 lg:pb-8">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-6">
          {renderPage()}
        </div>
      </main>

      {/* Mobile Bottom Tab Bar (iOS / Android Native-Feel Navigation) */}
      <nav className="lg:hidden fixed bottom-0 inset-x-0 z-30 bg-[#070E1B]/95 border-t border-slate-800 backdrop-blur-md grid px-1 py-1.5" style={{ gridTemplateColumns: `repeat(${mobileTabs.length}, minmax(0, 1fr))` }}>
        {mobileTabs.map((item) => {
          const active = activeTab === item.id;
          return (
            <button
              key={item.id}
              onClick={() => setActiveTab(item.id)}
              className={`flex flex-col items-center gap-0.5 py-1 rounded-lg text-[10px] font-medium relative ${
                active ? 'text-cyan-400' : 'text-slate-400'
              }`}
            >
              <item.icon className="w-4 h-4" />
              <span className="truncate">{item.label}</span>
            </button>
          );
        })}
      </nav>
    </div>
  );
}
