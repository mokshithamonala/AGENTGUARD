import { useState } from 'react';
import { Check, Download, Play, X } from 'lucide-react';
import { api } from '../api/client';
import type { ApprovalRecord, AuditEventRecord } from '../types/security';

interface AuditCentreViewProps {
  approvals: ApprovalRecord[];
  events: AuditEventRecord[];
  onRefresh: () => Promise<void>;
  onNotify: (msg: string) => void;
}

export function AuditCentreView({
  approvals,
  events,
  onRefresh,
  onNotify,
}: AuditCentreViewProps) {
  const [tab, setTab] = useState<'approvals' | 'audit'>('approvals');
  const [busyId, setBusyId] = useState<string | null>(null);
  const [filterText, setFilterText] = useState('');

  async function handleDecide(id: string, decision: 'approved' | 'rejected') {
    setBusyId(id);
    try {
      await api.decideApproval(id, {
        decision,
        note: decision === 'approved' ? 'Verified action hash and parameters' : 'Rejected by operator',
      });
      await onRefresh();
      onNotify(`Approval ${decision}.`);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Decision failed.');
    } finally {
      setBusyId(null);
    }
  }

  async function handleExecute(id: string) {
    setBusyId(id);
    try {
      const res = await api.executeApproval(id);
      await onRefresh();
      onNotify(res.approval.executionResult || 'Approved action executed.');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Execution blocked.');
    } finally {
      setBusyId(null);
    }
  }

  function exportAuditLog() {
    const blob = new Blob([JSON.stringify({ exportedAt: new Date().toISOString(), events }, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `agentguard-audit-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  const filteredEvents = events.filter((e) => {
    const q = filterText.trim().toLowerCase();
    if (!q) return true;
    return (
      e.summary.toLowerCase().includes(q) ||
      e.eventType.toLowerCase().includes(q) ||
      e.actor.toLowerCase().includes(q) ||
      (e.traceId || '').toLowerCase().includes(q)
    );
  });

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-slate-50">Audit &amp; Approvals Centre</h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Parameter-bound human approvals for privileged actions and tamper-evident operational
            audit logs.
          </p>
        </div>

        <div className="flex items-center gap-3">
          <div className="flex items-center gap-1 p-1 bg-[#0F1623] border border-slate-800 rounded-md">
            <button
              type="button"
              onClick={() => setTab('approvals')}
              className={`px-3 py-1.5 rounded text-xs font-medium transition-colors whitespace-nowrap ${
                tab === 'approvals'
                  ? 'bg-slate-800 text-cyan-300'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Human Approvals ({approvals.length})
            </button>
            <button
              type="button"
              onClick={() => setTab('audit')}
              className={`px-3 py-1.5 rounded text-xs font-medium transition-colors whitespace-nowrap ${
                tab === 'audit'
                  ? 'bg-slate-800 text-cyan-300'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Audit Trail ({events.length})
            </button>
          </div>

          <button
            type="button"
            onClick={exportAuditLog}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-md border border-slate-700 text-xs text-slate-200 hover:border-cyan-400 whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5" />
            Export Log
          </button>
        </div>
      </div>

      {tab === 'approvals' && (
        <div className="border border-slate-800 bg-[#0F1623] rounded-lg overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400 font-medium">
                <th className="py-2.5 px-4">Requested Action</th>
                <th className="py-2.5 px-3">SHA-256 Parameter Hash</th>
                <th className="py-2.5 px-3">Status</th>
                <th className="py-2.5 px-4 text-right">Governance Controls</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {approvals.map((a) => (
                <tr key={a.id} className="hover:bg-slate-800/30">
                  <td className="py-3 px-4">
                    <p className="font-medium text-slate-100">{a.title}</p>
                    <p className="text-[11px] font-mono text-slate-400 mt-0.5">
                      {a.actionType} · {a.repositoryName} · {a.targetRef} · by {a.requestedBy}
                    </p>
                    {a.executionResult && (
                      <p className="text-[11px] text-emerald-300 mt-1">{a.executionResult}</p>
                    )}
                  </td>
                  <td className="py-3 px-3 font-mono text-[11px] text-cyan-300 whitespace-nowrap">
                    {a.actionHash.slice(0, 16)}…
                  </td>
                  <td className="py-3 px-3 font-mono whitespace-nowrap">
                    <span
                      className={
                        a.status === 'executed'
                          ? 'text-emerald-400'
                          : a.status === 'approved'
                            ? 'text-cyan-300'
                            : a.status === 'pending'
                              ? 'text-amber-400'
                              : 'text-rose-400'
                      }
                    >
                      {a.status}
                    </span>
                  </td>
                  <td className="py-3 px-4 text-right whitespace-nowrap">
                    {a.status === 'pending' && (
                      <div className="inline-flex items-center gap-2">
                        <button
                          type="button"
                          disabled={busyId === a.id}
                          onClick={() => handleDecide(a.id, 'approved')}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-emerald-500/15 border border-emerald-500/40 text-emerald-300 hover:bg-emerald-500/25 disabled:opacity-50"
                        >
                          <Check className="w-3 h-3" />
                          Approve
                        </button>
                        <button
                          type="button"
                          disabled={busyId === a.id}
                          onClick={() => handleDecide(a.id, 'rejected')}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-rose-500/15 border border-rose-500/40 text-rose-300 hover:bg-rose-500/25 disabled:opacity-50"
                        >
                          <X className="w-3 h-3" />
                          Reject
                        </button>
                      </div>
                    )}
                    {a.status === 'approved' && (
                      <button
                        type="button"
                        disabled={busyId === a.id}
                        onClick={() => handleExecute(a.id)}
                        className="inline-flex items-center gap-1 px-3 py-1 rounded bg-cyan-400 text-slate-950 font-semibold hover:bg-cyan-300 disabled:opacity-50"
                      >
                        <Play className="w-3 h-3" />
                        Verify Hash &amp; Execute
                      </button>
                    )}
                    {(a.status === 'executed' || a.status === 'rejected' || a.status === 'invalidated') && (
                      <span className="text-slate-500 font-mono text-[11px]">
                        {a.decidedBy || 'Recorded'}
                      </span>
                    )}
                  </td>
                </tr>
              ))}
              {approvals.length === 0 && (
                <tr>
                  <td colSpan={4} className="py-8 text-center text-slate-400">
                    No privileged action approval requests yet. Open an Investigation Workspace and
                    click &ldquo;Request PR Review Approval&rdquo; to create a parameter-bound
                    approval request.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}

      {tab === 'audit' && (
        <div className="space-y-3">
          <input
            type="text"
            value={filterText}
            onChange={(e) => setFilterText(e.target.value)}
            placeholder="Filter audit trail by trace ID, event type, actor, or summary..."
            className="w-full max-w-md px-3 py-2 rounded-md bg-[#0F1623] border border-slate-700 text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-400"
          />

          <div className="border border-slate-800 bg-[#0F1623] rounded-lg overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400 font-medium">
                  <th className="py-2.5 px-4">Timestamp</th>
                  <th className="py-2.5 px-3">Event Type</th>
                  <th className="py-2.5 px-3">Actor</th>
                  <th className="py-2.5 px-3">Outcome</th>
                  <th className="py-2.5 px-4">Summary</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {filteredEvents.map((e) => (
                  <tr key={e.id} className="hover:bg-slate-800/30">
                    <td className="py-2.5 px-4 font-mono tabular-nums text-[11px] text-slate-400 whitespace-nowrap">
                      {new Date(e.createdAt).toLocaleString()}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-cyan-300 whitespace-nowrap">
                      {e.eventType}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-slate-300 whitespace-nowrap">
                      {e.actor}
                    </td>
                    <td className="py-2.5 px-3 font-mono whitespace-nowrap">
                      <span
                        className={
                          e.outcome === 'success'
                            ? 'text-emerald-400'
                            : e.outcome === 'blocked'
                              ? 'text-amber-400'
                              : 'text-rose-400'
                        }
                      >
                        {e.outcome}
                      </span>
                    </td>
                    <td className="py-2.5 px-4 text-slate-200">{e.summary}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
