import React, { useState } from 'react';
import { Lock, X } from 'lucide-react';
import { api } from '../api';

interface AdminAuthModalProps {
  open: boolean;
  onClose: () => void;
  onAuthenticated: () => void;
}

export function AdminAuthModal({ open, onClose, onAuthenticated }: AdminAuthModalProps) {
  const [apiKey, setApiKey] = useState('agentshield-admin-demo');
  const [operator, setOperator] = useState('soc_admin');
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  if (!open) return null;

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setError(null);
    try {
      await api.login(apiKey, operator);
      onAuthenticated();
      onClose();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-sm p-4">
      <div className="w-full max-w-md bg-navy-850 border border-navy-600 rounded-2xl p-6 shadow-2xl">
        <div className="flex items-center justify-between mb-4">
          <div className="flex items-center gap-2.5 text-white font-semibold">
            <div className="p-2 rounded-lg bg-cyan-500/15 text-cyan-300 border border-cyan-500/30">
              <Lock className="w-4 h-4" />
            </div>
            Authenticate SOC Administrator
          </div>
          <button onClick={onClose} className="text-slate-400 hover:text-white">
            <X className="w-4 h-4" />
          </button>
        </div>

        <p className="text-xs text-slate-400 mb-4">
          Quarantine, edge restoration, recovery release, and reset operations require a Bearer token issued by <code className="text-cyan-300">POST /auth/token</code>. Local dev key matches <code className="text-cyan-300">AGENTSHIELD_ADMIN_KEY</code>.
        </p>

        <form onSubmit={submit} className="space-y-3">
          <div>
            <label className="text-[11px] font-mono text-slate-300 block mb-1">Operator Name</label>
            <input
              value={operator}
              onChange={(e) => setOperator(e.target.value)}
              className="w-full bg-navy-950 border border-navy-600 rounded-lg px-3 py-2 text-xs text-white focus:outline-none focus:border-cyan-400"
              required
            />
          </div>
          <div>
            <label className="text-[11px] font-mono text-slate-300 block mb-1">Admin API Key</label>
            <input
              type="password"
              value={apiKey}
              onChange={(e) => setApiKey(e.target.value)}
              className="w-full bg-navy-950 border border-navy-600 rounded-lg px-3 py-2 text-xs font-mono text-white focus:outline-none focus:border-cyan-400"
              required
            />
          </div>
          {error && (
            <div className="text-xs text-red-300 bg-red-950/50 border border-red-500/40 rounded-lg px-3 py-2">
              {error}
            </div>
          )}
          <button
            type="submit"
            disabled={loading}
            className="w-full py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-navy-950 font-semibold text-xs transition disabled:opacity-50"
          >
            {loading ? 'Authenticating...' : 'Sign In & Unlock Admin Controls'}
          </button>
        </form>
      </div>
    </div>
  );
}
