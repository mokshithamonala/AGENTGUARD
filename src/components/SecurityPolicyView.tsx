import { useState } from 'react';
import { api } from '../api/client';
import type {
  RiskDecisionOutcome,
  SecurityPolicyRecord,
  Severity,
} from '../types/security';

interface SecurityPolicyViewProps {
  policies: SecurityPolicyRecord[];
  onRefresh: () => Promise<void>;
  onNotify: (msg: string) => void;
}

export function SecurityPolicyView({
  policies,
  onRefresh,
  onNotify,
}: SecurityPolicyViewProps) {
  const [busyId, setBusyId] = useState<string | null>(null);

  async function patchPolicy(
    policyId: string,
    payload: {
      enabled?: boolean;
      severity?: Severity;
      action?: RiskDecisionOutcome;
      requireApprovalToOverride?: boolean;
    }
  ) {
    setBusyId(policyId);
    try {
      await api.updatePolicy(policyId, payload);
      await onRefresh();
      onNotify('Security policy updated and recorded in audit trail.');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Policy update failed.');
    } finally {
      setBusyId(null);
    }
  }

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-bold text-slate-50">Security Policy Centre</h1>
        <p className="text-xs text-slate-400 mt-0.5">
          Configure deterministic rule enforcement, blocking thresholds, and human-approval
          override requirements. Changes apply immediately to all subsequent investigations.
        </p>
      </div>

      <div className="border border-slate-800 bg-[#0F1623] rounded-lg overflow-x-auto">
        <table className="w-full text-left border-collapse text-xs">
          <thead>
            <tr className="border-b border-slate-800 text-slate-400 font-medium">
              <th className="py-2.5 px-4">Rule</th>
              <th className="py-2.5 px-3">Category / CWE</th>
              <th className="py-2.5 px-3">Severity</th>
              <th className="py-2.5 px-3">Decision Action</th>
              <th className="py-2.5 px-3">Override Gate</th>
              <th className="py-2.5 px-4 text-right">Enabled</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {policies.map((p) => (
              <tr key={p.id} className="hover:bg-slate-800/30">
                <td className="py-3 px-4 max-w-md">
                  <p className="font-medium text-slate-100">{p.name}</p>
                  <p className="text-[11px] text-slate-400 mt-0.5">{p.description}</p>
                </td>
                <td className="py-3 px-3 font-mono text-slate-300 whitespace-nowrap">
                  {p.ruleKey} · {p.cwe}
                  <span className="block text-[11px] text-slate-500">{p.category}</span>
                </td>
                <td className="py-3 px-3 whitespace-nowrap">
                  <select
                    aria-label={`Severity for ${p.name}`}
                    disabled={busyId === p.id}
                    value={p.severity}
                    onChange={(e) =>
                      patchPolicy(p.id, { severity: e.target.value as Severity })
                    }
                    className="px-2 py-1 rounded bg-[#090D16] border border-slate-700 text-xs text-slate-200 focus:outline-none focus:border-cyan-400"
                  >
                    <option value="Critical">Critical</option>
                    <option value="High">High</option>
                    <option value="Medium">Medium</option>
                    <option value="Low">Low</option>
                  </select>
                </td>
                <td className="py-3 px-3 whitespace-nowrap">
                  <select
                    aria-label={`Enforcement action for ${p.name}`}
                    disabled={busyId === p.id}
                    value={p.action}
                    onChange={(e) =>
                      patchPolicy(p.id, { action: e.target.value as RiskDecisionOutcome })
                    }
                    className={`px-2 py-1 rounded bg-[#090D16] border border-slate-700 text-xs font-mono font-semibold focus:outline-none focus:border-cyan-400 ${
                      p.action === 'BLOCK'
                        ? 'text-rose-400'
                        : p.action === 'REVIEW'
                          ? 'text-amber-400'
                          : 'text-emerald-400'
                    }`}
                  >
                    <option value="BLOCK">BLOCK</option>
                    <option value="REVIEW">REVIEW</option>
                    <option value="ALLOW">ALLOW</option>
                  </select>
                </td>
                <td className="py-3 px-3 whitespace-nowrap">
                  <button
                    type="button"
                    disabled={busyId === p.id}
                    onClick={() =>
                      patchPolicy(p.id, {
                        requireApprovalToOverride: !p.requireApprovalToOverride,
                      })
                    }
                    className={`text-xs font-mono ${
                      p.requireApprovalToOverride ? 'text-cyan-300' : 'text-slate-500'
                    }`}
                  >
                    {p.requireApprovalToOverride ? 'Approval required' : 'Standard override'}
                  </button>
                </td>
                <td className="py-3 px-4 text-right whitespace-nowrap">
                  <button
                    type="button"
                    disabled={busyId === p.id}
                    onClick={() => patchPolicy(p.id, { enabled: !p.enabled })}
                    className={`px-2.5 py-1 rounded border text-xs font-medium transition-colors ${
                      p.enabled
                        ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
                        : 'border-slate-700 bg-[#090D16] text-slate-500'
                    }`}
                  >
                    {p.enabled ? 'Active' : 'Disabled'}
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
