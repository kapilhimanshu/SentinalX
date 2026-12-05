import React, { useEffect, useState } from 'react';
import {
  Users,
  UserPlus,
  Link2,
  ShieldCheck,
  KeyRound,
  LogOut,
  Copy,
  Check,
  AlertCircle,
  CreditCard,
  Ban,
  CheckCircle2,
  Trash2,
} from 'lucide-react';
import { apiFetch } from '../lib/api.js';

const ROLES = [
  { value: 'USER', label: 'End User (Assistant X + My Devices)' },
  { value: 'ANALYST', label: 'SOC Analyst (Ops & Audit, No Billing)' },
  { value: 'SECURITY_ADMIN', label: 'Security Admin (Full Org Admin)' },
  { value: 'OWNER', label: 'Client Owner (Full Admin & Billing)' },
];

export default function TeamUsersPage({ onNavigate }) {
  const [data, setData] = useState(null);
  const [tab, setTab] = useState('create'); // create | invite
  const [form, setForm] = useState({ fullName: '', email: '', role: 'USER', assignLicense: true });
  const [createdCreds, setCreatedCreds] = useState(null);
  const [createdInvite, setCreatedInvite] = useState(null);
  const [resetResult, setResetResult] = useState(null);
  const [error, setError] = useState('');
  const [seatsFull, setSeatsFull] = useState(false);
  const [copiedKey, setCopiedKey] = useState('');
  const [busy, setBusy] = useState(false);

  const load = async () => {
    const res = await apiFetch('/api/users');
    setData(res);
  };

  useEffect(() => {
    load();
  }, []);

  const copyText = (key, text) => {
    navigator.clipboard?.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(''), 1800);
  };

  const handleProvision = async (e) => {
    e.preventDefault();
    setError('');
    setSeatsFull(false);
    setCreatedCreds(null);
    setCreatedInvite(null);
    setBusy(true);

    try {
      if (tab === 'create') {
        const res = await apiFetch('/api/users/create', {
          method: 'POST',
          body: JSON.stringify(form),
        });
        setCreatedCreds(res);
      } else {
        const res = await apiFetch('/api/users/invite', {
          method: 'POST',
          body: JSON.stringify(form),
        });
        setCreatedInvite(res);
      }
      setForm({ fullName: '', email: '', role: 'USER', assignLicense: true });
      await load();
    } catch (err) {
      setError(err.message);
      if (/license|seat/i.test(err.message)) setSeatsFull(true);
    } finally {
      setBusy(false);
    }
  };

  const updateUser = async (userId, patch) => {
    setError('');
    try {
      await apiFetch(`/api/users/${userId}`, {
        method: 'PATCH',
        body: JSON.stringify(patch),
      });
      await load();
    } catch (err) {
      setError(err.message);
    }
  };

  const resetUserPassword = async (userId) => {
    setError('');
    const res = await apiFetch(`/api/users/${userId}/reset-password`, { method: 'POST' });
    setResetResult(res);
  };

  const revokeSessions = async (userId) => {
    setError('');
    await apiFetch(`/api/users/${userId}/revoke-sessions`, { method: 'POST' });
    setResetResult({ info: 'All active Web, iOS & Android sessions revoked for this user.' });
  };

  const revokeInvite = async (inviteId) => {
    await apiFetch(`/api/users/invite/${inviteId}`, { method: 'DELETE' });
    await load();
  };

  if (!data) return <div className="p-6 text-slate-400 text-sm">Loading Organization Users & License Assignments...</div>;

  const { seatPool, users, invites } = data;
  const pct = Math.min(100, Math.round(((seatPool.usedLicenses + seatPool.reservedByInvites) / Math.max(1, seatPool.purchasedLicenses)) * 100));

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-extrabold text-white flex items-center gap-2">
            <Users className="w-6 h-6 text-cyan-400" />
            Client Admin: Team Logins & License Seat Assignment
          </h1>
          <p className="text-xs sm:text-sm text-slate-400 mt-0.5">
            Provision employee accounts, assign or reclaim SentinalX licenses, issue one-time invite links, and control RBAC roles. End users never see billing.
          </p>
        </div>
        <button
          onClick={() => onNavigate('billing')}
          className="px-3.5 py-2 rounded-xl bg-emerald-500/20 hover:bg-emerald-500/30 text-emerald-300 border border-emerald-500/35 text-xs font-bold flex items-center gap-1.5 cursor-pointer"
        >
          <CreditCard className="w-4 h-4" /> Add More $2 Licenses
        </button>
      </div>

      {/* Live License Seat Pool */}
      <div className="sx-card-glow rounded-2xl p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 flex-1">
            <div>
              <div className="text-[11px] text-slate-400">Purchased Seats</div>
              <div className="text-2xl font-extrabold font-mono text-white">{seatPool.purchasedLicenses}</div>
            </div>
            <div>
              <div className="text-[11px] text-slate-400">Assigned Users</div>
              <div className="text-2xl font-extrabold font-mono text-cyan-400">{seatPool.usedLicenses}</div>
            </div>
            <div>
              <div className="text-[11px] text-slate-400">Reserved Invites</div>
              <div className="text-2xl font-extrabold font-mono text-amber-400">{seatPool.reservedByInvites}</div>
            </div>
            <div>
              <div className="text-[11px] text-slate-400">Available Seats</div>
              <div className={`text-2xl font-extrabold font-mono ${seatPool.availableLicenses > 0 ? 'text-emerald-400' : 'text-rose-400'}`}>
                {seatPool.availableLicenses}
              </div>
            </div>
          </div>
        </div>
        <div className="h-2 rounded-full bg-slate-900 overflow-hidden border border-slate-800">
          <div className={`h-full transition-all ${pct >= 90 ? 'bg-rose-500' : 'bg-gradient-to-r from-cyan-500 to-emerald-400'}`} style={{ width: `${pct}%` }} />
        </div>
      </div>

      {error && (
        <div className="rounded-xl bg-rose-500/15 border border-rose-500/40 p-3.5 text-xs text-rose-200 flex flex-wrap items-center justify-between gap-3">
          <span className="flex items-center gap-2"><AlertCircle className="w-4 h-4 text-rose-400 shrink-0" /> {error}</span>
          {seatsFull && (
            <button onClick={() => onNavigate('billing')} className="px-3 py-1.5 rounded-lg bg-emerald-500 text-slate-950 font-bold cursor-pointer">
              Buy Additional Seats ($2 ea)
            </button>
          )}
        </div>
      )}

      {/* Provision / Invite Card */}
      <div className="sx-card rounded-2xl p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex rounded-xl bg-slate-950 p-1 border border-slate-800 text-xs">
            <button
              type="button"
              onClick={() => setTab('create')}
              className={`px-3.5 py-1.5 rounded-lg font-bold flex items-center gap-1.5 cursor-pointer ${
                tab === 'create' ? 'bg-cyan-500 text-slate-950' : 'text-slate-400 hover:text-white'
              }`}
            >
              <UserPlus className="w-3.5 h-3.5" /> Direct Create Login (Temp Password)
            </button>
            <button
              type="button"
              onClick={() => setTab('invite')}
              className={`px-3.5 py-1.5 rounded-lg font-bold flex items-center gap-1.5 cursor-pointer ${
                tab === 'invite' ? 'bg-cyan-500 text-slate-950' : 'text-slate-400 hover:text-white'
              }`}
            >
              <Link2 className="w-3.5 h-3.5" /> Generate Signed Invite Link
            </button>
          </div>
        </div>

        <form onSubmit={handleProvision} className="grid sm:grid-cols-2 lg:grid-cols-12 gap-3 items-end">
          <div className="lg:col-span-3">
            <label className="text-xs text-slate-300 block mb-1">Full Name</label>
            <input
              required
              value={form.fullName}
              onChange={(e) => setForm({ ...form, fullName: e.target.value })}
              placeholder="Ananya Rao"
              className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs text-white"
            />
          </div>
          <div className="lg:col-span-3">
            <label className="text-xs text-slate-300 block mb-1">Work Email</label>
            <input
              type="email"
              required
              value={form.email}
              onChange={(e) => setForm({ ...form, email: e.target.value })}
              placeholder="ananya@company.com"
              className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs text-white"
            />
          </div>
          <div className="lg:col-span-3">
            <label className="text-xs text-slate-300 block mb-1">Assigned Role (RBAC)</label>
            <select
              value={form.role}
              onChange={(e) => setForm({ ...form, role: e.target.value })}
              className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs text-white"
            >
              {ROLES.map((r) => (
                <option key={r.value} value={r.value}>{r.label}</option>
              ))}
            </select>
          </div>
          <div className="lg:col-span-3">
            <button
              type="submit"
              disabled={busy}
              className="w-full py-2.5 px-4 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 text-slate-950 font-extrabold text-xs cursor-pointer disabled:opacity-60"
            >
              {busy ? 'Assigning...' : tab === 'create' ? 'Create & Assign 1 License' : 'Issue Invite Link (Reserves 1 Seat)'}
            </button>
          </div>
        </form>

        {/* One-time Onboarding Credentials Display */}
        {createdCreds && (
          <div className="rounded-xl bg-emerald-500/10 border border-emerald-500/35 p-4 text-xs space-y-2">
            <div className="font-bold text-emerald-300 flex items-center justify-between">
              <span className="flex items-center gap-1.5"><CheckCircle2 className="w-4 h-4" /> Licensed Account Created (Forced Password Change on First Login)</span>
              <button
                onClick={() =>
                  copyText(
                    'creds',
                    `SentinalX Login: ${window.location.origin}\nEmail: ${createdCreds.user.email}\nTemporary Password: ${createdCreds.temporaryPassword}\n(You will be prompted to set a new personal password on first sign-in.)`
                  )
                }
                className="px-2.5 py-1 rounded bg-emerald-500/20 text-emerald-200 flex items-center gap-1 cursor-pointer"
              >
                {copiedKey === 'creds' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                {copiedKey === 'creds' ? 'Copied' : 'Copy Onboarding Message'}
              </button>
            </div>
            <div className="grid sm:grid-cols-3 gap-2 font-mono text-[11px] bg-slate-950 rounded-lg p-3 border border-slate-800">
              <div><span className="text-slate-500">Email:</span> <span className="text-white">{createdCreds.user.email}</span></div>
              <div><span className="text-slate-500">Temp Password:</span> <span className="text-amber-300 font-bold">{createdCreds.temporaryPassword}</span></div>
              <div><span className="text-slate-500">Role:</span> <span className="text-cyan-300">{createdCreds.user.role}</span></div>
            </div>
          </div>
        )}

        {/* Signed Invite Link Display */}
        {createdInvite && (
          <div className="rounded-xl bg-cyan-500/10 border border-cyan-500/35 p-4 text-xs space-y-2">
            <div className="font-bold text-cyan-300 flex items-center justify-between">
              <span>Signed One-Time Invite Link Generated (1 License Reserved)</span>
              <button
                onClick={() => copyText('inv', createdInvite.inviteUrl)}
                className="px-2.5 py-1 rounded bg-cyan-500/20 text-cyan-200 flex items-center gap-1 cursor-pointer"
              >
                {copiedKey === 'inv' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                {copiedKey === 'inv' ? 'Copied Link' : 'Copy Invite Link'}
              </button>
            </div>
            <div className="font-mono text-[11px] bg-slate-950 rounded-lg p-3 border border-slate-800 text-cyan-200 break-all">
              {createdInvite.inviteUrl}
            </div>
          </div>
        )}

        {resetResult && (
          <div className="rounded-xl bg-amber-500/10 border border-amber-500/35 p-3.5 text-xs text-amber-200 flex flex-wrap items-center justify-between gap-2">
            {resetResult.info ? (
              <span>{resetResult.info}</span>
            ) : (
              <span>
                Password reset for <strong>{resetResult.email}</strong> — New Temp Password:{' '}
                <code className="px-2 py-0.5 rounded bg-slate-950 text-amber-300 font-bold">{resetResult.temporaryPassword}</code> (Must change on next login)
              </span>
            )}
            <button onClick={() => setResetResult(null)} className="text-slate-400 hover:text-white cursor-pointer">Dismiss</button>
          </div>
        )}
      </div>

      {/* Team Directory Table */}
      <div className="sx-card rounded-2xl p-5 space-y-3">
        <h2 className="text-sm font-bold text-white flex items-center gap-2">
          <ShieldCheck className="w-4 h-4 text-cyan-400" />
          Organization Users & Assigned Licenses ({users.length})
        </h2>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400">
                <th className="py-2 pr-3">User</th>
                <th className="py-2 pr-3">Role (RBAC)</th>
                <th className="py-2 pr-3">License Seat</th>
                <th className="py-2 pr-3">Status / MFA</th>
                <th className="py-2">Admin Controls</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {users.map((u) => (
                <tr key={u.id}>
                  <td className="py-3 pr-3">
                    <div className="font-semibold text-white">{u.full_name}</div>
                    <div className="text-[11px] font-mono text-slate-400">{u.email} • {u.deviceCount} device(s)</div>
                  </td>
                  <td className="py-3 pr-3">
                    {u.role === 'SUPER_ADMIN' ? (
                      <span className="font-mono text-[10px] font-bold px-2.5 py-1 rounded-full bg-violet-500/20 text-violet-300 border border-violet-500/35">
                        SUPER_ADMIN
                      </span>
                    ) : (
                      <select
                        value={u.role}
                        onChange={(e) => updateUser(u.id, { role: e.target.value })}
                        className="rounded-lg bg-slate-950 border border-slate-700 px-2 py-1 text-[11px] font-mono text-cyan-300"
                      >
                        <option value="USER">USER</option>
                        <option value="ANALYST">ANALYST</option>
                        <option value="SECURITY_ADMIN">SECURITY_ADMIN</option>
                        <option value="OWNER">OWNER</option>
                      </select>
                    )}
                  </td>
                  <td className="py-3 pr-3">
                    <button
                      disabled={u.role === 'SUPER_ADMIN'}
                      onClick={() => updateUser(u.id, { licenseAssigned: !u.licenseAssigned })}
                      className={`text-[10px] font-mono font-bold px-2.5 py-1 rounded-full cursor-pointer disabled:opacity-50 ${
                        u.licenseAssigned
                          ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/35'
                          : 'bg-slate-800 text-slate-400 border border-slate-700'
                      }`}
                    >
                      {u.licenseAssigned ? 'LICENSE ASSIGNED' : 'UNASSIGNED (Click to Assign)'}
                    </button>
                  </td>
                  <td className="py-3 pr-3">
                    <div className="flex items-center gap-1.5">
                      <span className={`text-[10px] font-bold px-2 py-0.5 rounded-full ${
                        u.status === 'ACTIVE' ? 'bg-emerald-500/15 text-emerald-300' : 'bg-rose-500/20 text-rose-300'
                      }`}>
                        {u.status}
                      </span>
                      <span className={`text-[10px] font-mono px-2 py-0.5 rounded-full ${
                        u.mfaEnabled ? 'bg-cyan-500/15 text-cyan-300' : 'bg-slate-800 text-slate-500'
                      }`}>
                        {u.mfaEnabled ? 'MFA ON' : 'No MFA'}
                      </span>
                    </div>
                  </td>
                  <td className="py-3">
                    <div className="flex flex-wrap gap-1.5">
                      <button
                        onClick={() => resetUserPassword(u.id)}
                        className="px-2 py-1 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-300 text-[11px] flex items-center gap-1 cursor-pointer"
                        title="Issue new temporary password"
                      >
                        <KeyRound className="w-3 h-3 text-amber-400" /> Reset Pwd
                      </button>
                      <button
                        onClick={() => revokeSessions(u.id)}
                        className="px-2 py-1 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-300 text-[11px] flex items-center gap-1 cursor-pointer"
                        title="Force logout across Web, iOS & Android"
                      >
                        <LogOut className="w-3 h-3 text-cyan-400" /> Revoke
                      </button>
                      {u.role !== 'SUPER_ADMIN' && (
                        <button
                          onClick={() => updateUser(u.id, { status: u.status === 'ACTIVE' ? 'SUSPENDED' : 'ACTIVE' })}
                          className={`px-2 py-1 rounded-lg text-[11px] font-semibold flex items-center gap-1 cursor-pointer ${
                            u.status === 'ACTIVE'
                              ? 'bg-rose-500/15 text-rose-300 border border-rose-500/30'
                              : 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/30'
                          }`}
                        >
                          <Ban className="w-3 h-3" /> {u.status === 'ACTIVE' ? 'Suspend' : 'Activate'}
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Pending Invites */}
      {invites.length > 0 && (
        <div className="sx-card rounded-2xl p-5 space-y-3">
          <h2 className="text-sm font-bold text-white">Pending One-Time Invites ({invites.length} seat(s) reserved)</h2>
          <div className="space-y-2">
            {invites.map((inv) => (
              <div key={inv.id} className="rounded-xl bg-slate-950 border border-slate-800 p-3 flex flex-wrap items-center justify-between gap-2 text-xs">
                <div>
                  <span className="font-bold text-white">{inv.full_name}</span>{' '}
                  <span className="font-mono text-slate-400">({inv.email})</span> • Role:{' '}
                  <span className="font-mono text-cyan-300">{inv.role}</span>
                </div>
                <button
                  onClick={() => revokeInvite(inv.id)}
                  className="px-2.5 py-1 rounded-lg bg-rose-500/15 text-rose-300 border border-rose-500/30 text-[11px] font-semibold flex items-center gap-1 cursor-pointer"
                >
                  <Trash2 className="w-3 h-3" /> Revoke & Free Seat
                </button>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
