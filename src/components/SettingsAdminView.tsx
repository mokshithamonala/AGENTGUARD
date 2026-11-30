import { useEffect, useState } from 'react';
import { Save } from 'lucide-react';
import { api } from '../api/client';
import type { KillSwitchState, UserProfile, WorkspaceSettings } from '../types/security';

interface SettingsAdminViewProps {
  killSwitch: KillSwitchState | null;
  onToggleKillSwitch: () => void;
  onNotify: (msg: string) => void;
}

export function SettingsAdminView({
  killSwitch,
  onToggleKillSwitch,
  onNotify,
}: SettingsAdminViewProps) {
  const [settings, setSettings] = useState<WorkspaceSettings | null>(null);
  const [members, setMembers] = useState<UserProfile[]>([]);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    api
      .settings()
      .then((res) => {
        setSettings(res.settings);
        setMembers(res.members);
      })
      .catch(() => {});
  }, []);

  async function handleSave(e: React.FormEvent) {
    e.preventDefault();
    if (!settings) return;
    setSaving(true);
    try {
      const res = await api.updateSettings(settings);
      setSettings(res.settings);
      onNotify('Workspace settings saved and audited.');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Failed to update settings.');
    } finally {
      setSaving(false);
    }
  }

  if (!settings) {
    return (
      <div className="h-48 border border-slate-800 bg-[#0F1623] rounded-lg animate-pulse" />
    );
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-slate-50">Settings &amp; Administration</h1>
        <p className="text-xs text-slate-400 mt-0.5">
          Organisation identity, Gemini model selection, runtime limits, member roles, and
          emergency Kill Switch governance.
        </p>
      </div>

      <form
        onSubmit={handleSave}
        className="border border-slate-800 bg-[#0F1623] rounded-lg p-5 space-y-5"
      >
        <div className="grid md:grid-cols-2 gap-4">
          <div>
            <label className="block text-xs text-slate-300 mb-1.5">Organisation Name</label>
            <input
              type="text"
              value={settings.organisationName}
              onChange={(e) =>
                setSettings({ ...settings, organisationName: e.target.value })
              }
              className="w-full px-3 py-2 rounded-md bg-[#090D16] border border-slate-700 text-xs text-slate-100 focus:outline-none focus:border-cyan-400"
            />
          </div>

          <div>
            <label className="block text-xs text-slate-300 mb-1.5">
              Gemini Reasoning Model (Server-Side)
            </label>
            <select
              value={settings.geminiModel}
              onChange={(e) => setSettings({ ...settings, geminiModel: e.target.value })}
              className="w-full px-3 py-2 rounded-md bg-[#090D16] border border-slate-700 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-400"
            >
              {settings.availableModels.map((m) => (
                <option key={m} value={m}>
                  {m}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label className="block text-xs text-slate-300 mb-1.5">
              Max Concurrent Autonomous Jobs
            </label>
            <input
              type="number"
              min={1}
              max={16}
              value={settings.maxConcurrentJobs}
              onChange={(e) =>
                setSettings({ ...settings, maxConcurrentJobs: Number(e.target.value) })
              }
              className="w-full px-3 py-2 rounded-md bg-[#090D16] border border-slate-700 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-400"
            />
          </div>

          <div>
            <label className="block text-xs text-slate-300 mb-1.5">
              Audit Log Retention (Days)
            </label>
            <input
              type="number"
              min={7}
              max={3650}
              value={settings.auditRetentionDays}
              onChange={(e) =>
                setSettings({ ...settings, auditRetentionDays: Number(e.target.value) })
              }
              className="w-full px-3 py-2 rounded-md bg-[#090D16] border border-slate-700 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-400"
            />
          </div>
        </div>

        <div className="grid sm:grid-cols-2 gap-3 border-t border-slate-800 pt-4 text-xs">
          <label className="flex items-center gap-2.5 text-slate-200 cursor-pointer">
            <input
              type="checkbox"
              checked={settings.blockOnCritical}
              onChange={(e) => setSettings({ ...settings, blockOnCritical: e.target.checked })}
            />
            Block pull requests on verified Critical findings
          </label>
          <label className="flex items-center gap-2.5 text-slate-200 cursor-pointer">
            <input
              type="checkbox"
              checked={settings.blockOnPromptInjection}
              onChange={(e) =>
                setSettings({ ...settings, blockOnPromptInjection: e.target.checked })
              }
            />
            Block pull requests on prompt injection attempts
          </label>
          <label className="flex items-center gap-2.5 text-slate-200 cursor-pointer">
            <input
              type="checkbox"
              checked={settings.requireApprovalForGithubWrites}
              onChange={(e) =>
                setSettings({ ...settings, requireApprovalForGithubWrites: e.target.checked })
              }
            />
            Require human approval for all GitHub write operations
          </label>
          <div className="flex items-center gap-2 text-slate-400 font-mono">
            <span>Automatic PR Merging:</span>
            <span className="text-rose-400">Permanently Disabled</span>
          </div>
        </div>

        <div className="flex items-center justify-between pt-3 border-t border-slate-800">
          <button
            type="button"
            onClick={onToggleKillSwitch}
            className={`px-3.5 py-2 rounded-md border text-xs font-medium ${
              killSwitch?.active
                ? 'border-rose-500/50 bg-rose-500/15 text-rose-300'
                : 'border-slate-700 text-slate-300 hover:border-rose-500/40 hover:text-rose-300'
            }`}
          >
            {killSwitch?.active
              ? 'Deactivate Backend Kill Switch'
              : 'Activate Emergency Kill Switch'}
          </button>

          <button
            type="submit"
            disabled={saving}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-md bg-cyan-400 text-slate-950 text-xs font-semibold hover:bg-cyan-300 disabled:opacity-50"
          >
            <Save className="w-3.5 h-3.5" />
            {saving ? 'Saving…' : 'Save Settings'}
          </button>
        </div>
      </form>

      <div className="border border-slate-800 bg-[#0F1623] rounded-lg overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-800">
          <h2 className="text-sm font-semibold text-slate-100">
            Organisation Members &amp; Roles ({members.length})
          </h2>
        </div>
        <table className="w-full text-left border-collapse text-xs">
          <thead>
            <tr className="border-b border-slate-800 text-slate-400 font-medium">
              <th className="py-2.5 px-4">Member</th>
              <th className="py-2.5 px-3">Email</th>
              <th className="py-2.5 px-3">Role</th>
              <th className="py-2.5 px-4 text-right">Joined</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {members.map((m) => (
              <tr key={m.id}>
                <td className="py-2.5 px-4 font-medium text-slate-100">{m.name}</td>
                <td className="py-2.5 px-3 font-mono text-slate-300">{m.email}</td>
                <td className="py-2.5 px-3 font-mono text-cyan-300">{m.role}</td>
                <td className="py-2.5 px-4 text-right font-mono tabular-nums text-slate-400">
                  {new Date(m.createdAt).toLocaleDateString()}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
