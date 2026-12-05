import React, { useEffect, useState } from 'react';
import {
  Bell,
  Zap,
  ShieldAlert,
  CheckCircle2,
  Play,
  Plus,
  RefreshCw,
  AlertTriangle,
  Sparkles,
} from 'lucide-react';
import { apiFetch } from '../lib/api.js';
import { useAuth } from '../context/AuthContext.jsx';

export default function NotificationsTriggersPage({ onUnreadChange }) {
  const { user } = useAuth();
  const [data, setData] = useState(null);
  const [execReceipt, setExecReceipt] = useState(null);
  const [busyKey, setBusyKey] = useState('');
  const [showNewTrigger, setShowNewTrigger] = useState(false);
  const [trigForm, setTrigForm] = useState({
    name: '',
    description: '',
    eventType: 'ACTION_DENIED',
    minSeverity: 'HIGH',
    dispatchSiem: true,
  });

  const canManageTriggers = ['SUPER_ADMIN', 'OWNER', 'SECURITY_ADMIN'].includes(user?.role);

  const load = async () => {
    const res = await apiFetch('/api/notifications');
    setData(res);
    onUnreadChange?.(res.unreadCount || 0);
  };

  useEffect(() => {
    load();
  }, []);

  const executeIntegratedAction = async (notifId, action) => {
    const key = `${notifId}:${action.type}`;
    setBusyKey(key);
    setExecReceipt(null);
    try {
      const res = await apiFetch(`/api/notifications/${notifId}/execute-action`, {
        method: 'POST',
        body: JSON.stringify({ actionType: action.type, targetId: action.targetId }),
      });
      setExecReceipt({ type: 'success', text: res.summary, actionType: res.actionType });
      await load();
    } catch (err) {
      setExecReceipt({ type: 'error', text: err.message });
    } finally {
      setBusyKey('');
    }
  };

  const toggleTrigger = async (id) => {
    await apiFetch(`/api/notifications/triggers/${id}/toggle`, { method: 'PATCH' });
    await load();
  };

  const testFireTrigger = async (id) => {
    setBusyKey(`test:${id}`);
    try {
      const res = await apiFetch(`/api/notifications/triggers/${id}/test`, { method: 'POST' });
      setExecReceipt({
        type: 'success',
        text: `Trigger fired! Created ${res.notificationsCreated.length} role-tailored alert(s) (User + Admin/Super Admin) & dispatched ${res.siemDispatches.length} signed SIEM webhook(s).`,
      });
      await load();
    } finally {
      setBusyKey('');
    }
  };

  const createTrigger = async (e) => {
    e.preventDefault();
    await apiFetch('/api/notifications/triggers', {
      method: 'POST',
      body: JSON.stringify({
        ...trigForm,
        notifyRoles: ['USER', 'ANALYST', 'OWNER', 'SUPER_ADMIN'],
      }),
    });
    setShowNewTrigger(false);
    setTrigForm({ name: '', description: '', eventType: 'ACTION_DENIED', minSeverity: 'HIGH', dispatchSiem: true });
    await load();
  };

  if (!data) return <div className="p-6 text-slate-400 text-sm">Loading Threat Notifications & Automated Triggers...</div>;

  const btnStyle = (style) => {
    if (style === 'danger') return 'bg-rose-500/20 hover:bg-rose-500/30 text-rose-200 border border-rose-500/40';
    if (style === 'success') return 'bg-emerald-500/20 hover:bg-emerald-500/30 text-emerald-200 border border-emerald-500/40';
    if (style === 'primary') return 'bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-200 border border-cyan-500/40';
    return 'bg-slate-900 hover:bg-slate-800 text-slate-200 border border-slate-700';
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-extrabold text-white flex items-center gap-2">
            <Bell className="w-6 h-6 text-cyan-400" />
            {data.isAdminView ? 'Threat Notifications, Automated Triggers & Response Actions' : 'My Security Alerts & Recommended Actions'}
          </h1>
          <p className="text-xs sm:text-sm text-slate-400 mt-0.5">
            {data.isAdminView
              ? 'Role-routed alerts for Super Admin, Client Admin & SOC with 1-click backend-integrated containment, patching, session revocation & SIEM dispatch.'
              : 'Plain-language Assistant "X" warnings addressed to you with clear recommended next steps and safe 1-click actions.'}
          </p>
        </div>
        <button onClick={load} className="p-2 rounded-xl bg-slate-900 border border-slate-800 text-slate-300 hover:text-white cursor-pointer">
          <RefreshCw className="w-4 h-4" />
        </button>
      </div>

      {execReceipt && (
        <div className={`rounded-xl p-4 text-xs flex items-center gap-2 border ${
          execReceipt.type === 'success'
            ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-200'
            : 'bg-rose-500/15 border-rose-500/40 text-rose-200'
        }`}>
          {execReceipt.type === 'success' ? <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" /> : <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0" />}
          <span><strong>Backend Action Executed:</strong> {execReceipt.text}</span>
        </div>
      )}

      {/* Active Threat Notifications with Integrated Actions */}
      <div className="space-y-4">
        {data.notifications.length === 0 ? (
          <div className="sx-card rounded-2xl p-10 text-center text-sm text-slate-400">
            No threat notifications right now. You are all caught up!
          </div>
        ) : (
          data.notifications.map((n) => (
            <div
              key={n.id}
              className={`sx-card rounded-2xl p-5 space-y-3.5 ${
                n.status === 'RESOLVED'
                  ? 'opacity-70 border-slate-800'
                  : n.severity === 'CRITICAL'
                  ? 'border-rose-500/50'
                  : n.severity === 'HIGH'
                  ? 'border-amber-500/40'
                  : 'border-cyan-500/30'
              }`}
            >
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div className="flex items-start gap-3">
                  <div className={`w-9 h-9 rounded-xl flex items-center justify-center shrink-0 ${
                    n.severity === 'CRITICAL' ? 'bg-rose-500/20 text-rose-400' : n.severity === 'HIGH' ? 'bg-amber-500/20 text-amber-400' : 'bg-cyan-500/15 text-cyan-400'
                  }`}>
                    <ShieldAlert className="w-5 h-5" />
                  </div>
                  <div>
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className="text-sm font-bold text-white">{n.title}</span>
                      <span className={`text-[10px] font-mono font-bold px-2 py-0.5 rounded-full ${
                        n.severity === 'CRITICAL' ? 'bg-rose-500/20 text-rose-300' : n.severity === 'HIGH' ? 'bg-amber-500/20 text-amber-300' : 'bg-blue-500/20 text-blue-300'
                      }`}>
                        {n.severity}
                      </span>
                      <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-slate-900 text-slate-400 border border-slate-800">
                        {n.event_type}
                      </span>
                    </div>
                    <p className="text-xs text-slate-300 mt-1">{n.message}</p>
                  </div>
                </div>
                <span className={`text-[10px] font-mono font-bold px-2.5 py-1 rounded-full ${
                  n.status === 'RESOLVED'
                    ? 'bg-emerald-500/20 text-emerald-300'
                    : n.status === 'UNREAD'
                    ? 'bg-cyan-500/20 text-cyan-300'
                    : 'bg-slate-800 text-slate-400'
                }`}>
                  {n.status}
                </span>
              </div>

              {/* Recommended Next Steps */}
              <div className="rounded-xl bg-slate-950/90 border border-slate-800 p-3.5 space-y-1.5">
                <div className="text-[11px] font-bold uppercase tracking-wider text-cyan-300 flex items-center gap-1.5">
                  <Sparkles className="w-3.5 h-3.5" /> Recommended Next Steps
                </div>
                <ul className="space-y-1">
                  {n.recommendedSteps.map((step, idx) => (
                    <li key={idx} className="text-xs text-slate-300 flex items-start gap-2">
                      <span className="text-cyan-400 font-mono">{idx + 1}.</span>
                      <span>{step}</span>
                    </li>
                  ))}
                </ul>
              </div>

              {/* 1-Click Backend-Integrated Action Buttons */}
              {n.actionIntegrations.length > 0 && n.status !== 'RESOLVED' && (
                <div className="flex flex-wrap gap-2 pt-1">
                  {n.actionIntegrations.map((act, idx) => {
                    const key = `${n.id}:${act.type}`;
                    return (
                      <button
                        key={idx}
                        disabled={busyKey === key}
                        onClick={() => executeIntegratedAction(n.id, act)}
                        className={`px-3 py-1.5 rounded-lg text-xs font-bold transition cursor-pointer disabled:opacity-50 ${btnStyle(act.style)}`}
                      >
                        {busyKey === key ? 'Executing...' : act.label}
                      </button>
                    );
                  })}
                </div>
              )}

              {/* Executed Action Audit Receipts */}
              {n.executedActions.length > 0 && (
                <div className="pt-2 border-t border-slate-800 space-y-1">
                  {n.executedActions.map((ex, i) => (
                    <div key={i} className="text-[11px] text-emerald-300 flex items-center gap-1.5 font-mono">
                      <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                      <span>[{ex.actionType}] {ex.summary} ({ex.executedBy})</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          ))
        )}
      </div>

      {/* Automated Trigger Rules Engine (Admin & Super Admin View) */}
      {data.isAdminView && (
        <div className="sx-card-glow rounded-2xl p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-bold text-white flex items-center gap-2">
                <Zap className="w-4 h-4 text-amber-400" />
                Automated Threat Triggers & Escalation Routing (Users → Client Admin → Super Admin → SIEM)
              </h2>
              <p className="text-[11px] text-slate-400 mt-0.5">
                Automatically routes notifications, recommended next steps, and HMAC-SHA256 SIEM webhooks whenever threats occur.
              </p>
            </div>
            {canManageTriggers && (
              <button
                onClick={() => setShowNewTrigger((v) => !v)}
                className="px-3 py-1.5 rounded-lg bg-cyan-500 text-slate-950 font-bold text-xs flex items-center gap-1 cursor-pointer"
              >
                <Plus className="w-3.5 h-3.5" /> Add Trigger Rule
              </button>
            )}
          </div>

          {showNewTrigger && (
            <form onSubmit={createTrigger} className="rounded-xl bg-slate-950 border border-slate-800 p-4 grid sm:grid-cols-4 gap-3 items-end">
              <div>
                <label className="text-[11px] text-slate-400 block mb-1">Trigger Name</label>
                <input
                  required
                  value={trigForm.name}
                  onChange={(e) => setTrigForm({ ...trigForm, name: e.target.value })}
                  placeholder="Executive Account Risk Trigger"
                  className="w-full rounded-lg bg-slate-900 border border-slate-700 px-3 py-2 text-xs text-white"
                />
              </div>
              <div>
                <label className="text-[11px] text-slate-400 block mb-1">Event Type</label>
                <select
                  value={trigForm.eventType}
                  onChange={(e) => setTrigForm({ ...trigForm, eventType: e.target.value })}
                  className="w-full rounded-lg bg-slate-900 border border-slate-700 px-3 py-2 text-xs text-white"
                >
                  <option value="ACTION_DENIED">ACTION_DENIED</option>
                  <option value="ACTION_APPROVAL_REQUIRED">ACTION_APPROVAL_REQUIRED</option>
                  <option value="ASSISTANT_THREAT_DETECTED">ASSISTANT_THREAT_DETECTED</option>
                  <option value="DEVICE_AT_RISK">DEVICE_AT_RISK</option>
                  <option value="HONEYTOKEN_TRIGGERED">HONEYTOKEN_TRIGGERED</option>
                </select>
              </div>
              <div>
                <label className="text-[11px] text-slate-400 block mb-1">Min Severity</label>
                <select
                  value={trigForm.minSeverity}
                  onChange={(e) => setTrigForm({ ...trigForm, minSeverity: e.target.value })}
                  className="w-full rounded-lg bg-slate-900 border border-slate-700 px-3 py-2 text-xs text-white"
                >
                  <option>MEDIUM</option>
                  <option>HIGH</option>
                  <option>CRITICAL</option>
                </select>
              </div>
              <button type="submit" className="py-2 px-4 rounded-lg bg-emerald-500 text-slate-950 font-bold text-xs cursor-pointer">
                Save Trigger
              </button>
            </form>
          )}

          <div className="grid md:grid-cols-2 gap-3">
            {data.triggers.map((tr) => (
              <div key={tr.id} className="rounded-xl bg-slate-950 border border-slate-800 p-4 space-y-2.5">
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="text-xs font-bold text-white">{tr.name}</div>
                    <div className="text-[11px] text-slate-400 mt-0.5">{tr.description}</div>
                  </div>
                  {canManageTriggers && (
                    <button
                      onClick={() => toggleTrigger(tr.id)}
                      className={`shrink-0 px-2.5 py-1 rounded-lg text-[10px] font-bold cursor-pointer ${
                        tr.enabled ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/35' : 'bg-slate-800 text-slate-400'
                      }`}
                    >
                      {tr.enabled ? 'ACTIVE' : 'PAUSED'}
                    </button>
                  )}
                </div>
                <div className="flex flex-wrap items-center justify-between gap-2 text-[10px] font-mono text-slate-400 pt-1 border-t border-slate-800/80">
                  <span>{tr.event_type} ≥ {tr.min_severity} • Fired: {tr.fired_count}×</span>
                  <button
                    onClick={() => testFireTrigger(tr.id)}
                    disabled={busyKey === `test:${tr.id}`}
                    className="px-2.5 py-1 rounded bg-amber-500/15 hover:bg-amber-500/25 text-amber-300 border border-amber-500/35 font-bold flex items-center gap-1 cursor-pointer"
                  >
                    <Play className="w-3 h-3" /> {busyKey === `test:${tr.id}` ? 'Firing...' : 'Test Trigger Live'}
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
