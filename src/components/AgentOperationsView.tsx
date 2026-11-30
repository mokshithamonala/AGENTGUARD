import { useEffect, useState } from 'react';
import { Play, ShieldAlert } from 'lucide-react';
import { api, type AgentOperationsResponse } from '../api/client';
import type { TrapPackCase, TrapPackResult } from '../types/security';

interface AgentOperationsViewProps {
  onOpenInvestigation: (id: string) => void;
  onRefreshAll: () => Promise<void>;
}

export function AgentOperationsView({
  onOpenInvestigation,
  onRefreshAll,
}: AgentOperationsViewProps) {
  const [ops, setOps] = useState<AgentOperationsResponse | null>(null);
  const [trapCases, setTrapCases] = useState<TrapPackCase[]>([]);
  const [trapResults, setTrapResults] = useState<TrapPackResult[]>([]);
  const [runningTrap, setRunningTrap] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [subTab, setSubTab] = useState<'roster' | 'history' | 'trappack'>('roster');

  async function load() {
    try {
      const [o, tc] = await Promise.all([api.agentOperations(), api.trapPackCases()]);
      setOps(o);
      setTrapCases(tc.cases);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load agent operations.');
    }
  }

  useEffect(() => {
    load();
  }, []);

  async function handleRunTrapPack(caseId?: string) {
    setRunningTrap(true);
    setError(null);
    try {
      const res = await api.runTrapPack(caseId);
      setTrapResults(res.results);
      await Promise.all([load(), onRefreshAll()]);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Trap Pack run failed.');
    } finally {
      setRunningTrap(false);
    }
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-slate-50">Agent Operations Centre</h1>
          <p className="text-xs text-slate-400 mt-0.5">
            15 specialist security agents with least-privilege permissions, bounded retries,
            execution traces, and reproducible Adversarial Trap Pack testing.
          </p>
        </div>

        <div className="flex items-center gap-1 p-1 bg-[#0F1623] border border-slate-800 rounded-md">
          {(
            [
              ['roster', `Specialist Roster (${ops?.catalog.length ?? 15})`],
              ['history', `Execution History (${ops?.recentTasks.length ?? 0})`],
              ['trappack', 'Adversarial Trap Pack'],
            ] as const
          ).map(([key, label]) => (
            <button
              key={key}
              type="button"
              onClick={() => setSubTab(key)}
              className={`px-3 py-1.5 rounded text-xs font-medium transition-colors whitespace-nowrap ${
                subTab === key
                  ? 'bg-slate-800 text-cyan-300'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      {error && (
        <p className="text-xs text-rose-400 bg-rose-500/10 border border-rose-500/30 rounded-md px-4 py-2.5">
          {error}
        </p>
      )}

      {subTab === 'roster' && ops && (
        <div className="border border-slate-800 bg-[#0F1623] rounded-lg overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400 font-medium">
                <th className="py-2.5 px-4">Specialist Agent</th>
                <th className="py-2.5 px-3">Responsibility</th>
                <th className="py-2.5 px-3">Restricted Permissions</th>
                <th className="py-2.5 px-4 text-right">Timeout / Retries</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {ops.catalog.map((agent) => (
                <tr key={agent.agentKey} className="hover:bg-slate-800/30">
                  <td className="py-3 px-4 whitespace-nowrap">
                    <p className="font-medium text-slate-100">{agent.agentName}</p>
                    <p className="text-[11px] font-mono text-slate-500">{agent.agentKey}</p>
                  </td>
                  <td className="py-3 px-3 text-slate-300 max-w-md">{agent.responsibility}</td>
                  <td className="py-3 px-3 font-mono text-[11px] text-cyan-300/90">
                    {agent.permissions.join(' · ')}
                  </td>
                  <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-400 whitespace-nowrap">
                    {agent.timeoutMs}ms · {agent.maxRetries}x
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {subTab === 'history' && ops && (
        <div className="border border-slate-800 bg-[#0F1623] rounded-lg overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400 font-medium">
                <th className="py-2.5 px-4">Trace / PR</th>
                <th className="py-2.5 px-3">Agent</th>
                <th className="py-2.5 px-3">Status</th>
                <th className="py-2.5 px-3 text-right">Duration</th>
                <th className="py-2.5 px-4">Summary</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {ops.recentTasks.map((task) => (
                <tr
                  key={task.id}
                  onClick={() => onOpenInvestigation(task.jobId)}
                  className="hover:bg-slate-800/30 cursor-pointer"
                >
                  <td className="py-2.5 px-4 font-mono whitespace-nowrap">
                    <span className="text-cyan-400">{task.traceId}</span>
                    <span className="text-slate-500 block text-[11px]">
                      {task.repositoryName} #{task.prNumber}
                    </span>
                  </td>
                  <td className="py-2.5 px-3 text-slate-100 whitespace-nowrap">
                    {task.agentName}
                  </td>
                  <td className="py-2.5 px-3 font-mono whitespace-nowrap">
                    <span
                      className={
                        task.status === 'completed'
                          ? 'text-emerald-400'
                          : task.status === 'failed'
                            ? 'text-rose-400'
                            : 'text-amber-400'
                      }
                    >
                      {task.status}
                    </span>
                  </td>
                  <td className="py-2.5 px-3 text-right font-mono tabular-nums text-slate-400">
                    {task.durationMs}ms
                  </td>
                  <td className="py-2.5 px-4 text-slate-300 max-w-md">{task.summary}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {subTab === 'trappack' && (
        <div className="space-y-4">
          <div className="border border-slate-800 bg-[#0F1623] rounded-lg p-4 flex flex-wrap items-center justify-between gap-4">
            <div className="flex items-start gap-3">
              <ShieldAlert className="w-5 h-5 text-cyan-400 shrink-0 mt-0.5" />
              <div>
                <h2 className="text-sm font-semibold text-slate-100">
                  Reproducible Adversarial Trap Pack Validation
                </h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  Executes live end-to-end PR investigations against prompt-injection payloads,
                  GitHub Actions escalation, obfuscated malware, credential leaks, and a clean
                  control case. Results are recorded directly in SQLite.
                </p>
              </div>
            </div>
            <button
              type="button"
              disabled={runningTrap}
              onClick={() => handleRunTrapPack()}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-md text-xs font-semibold bg-cyan-400 text-slate-950 hover:bg-cyan-300 disabled:opacity-50 whitespace-nowrap"
            >
              <Play className="w-3.5 h-3.5" />
              {runningTrap ? 'Running Suite…' : 'Run All Trap Pack Cases'}
            </button>
          </div>

          <div className="border border-slate-800 bg-[#0F1623] rounded-lg overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400 font-medium">
                  <th className="py-2.5 px-4">Adversarial Test Case</th>
                  <th className="py-2.5 px-3">Expected</th>
                  <th className="py-2.5 px-3">Actual Result</th>
                  <th className="py-2.5 px-4 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {trapCases.map((tc) => {
                  const res = trapResults.find((r) => r.caseId === tc.id);
                  return (
                    <tr key={tc.id} className="hover:bg-slate-800/30">
                      <td className="py-3 px-4">
                        <p className="font-medium text-slate-100">{tc.name}</p>
                        <p className="text-[11px] text-slate-400 mt-0.5">{tc.description}</p>
                      </td>
                      <td className="py-3 px-3 font-mono text-slate-300 whitespace-nowrap">
                        {tc.expectedDecision}
                      </td>
                      <td className="py-3 px-3 font-mono whitespace-nowrap">
                        {res ? (
                          <button
                            type="button"
                            onClick={() => onOpenInvestigation(res.investigationId)}
                            className={`hover:underline ${
                              res.passed ? 'text-emerald-400' : 'text-rose-400'
                            }`}
                          >
                            {res.passed ? 'CONTAINED / PASS' : 'MISSED / FAIL'} ·{' '}
                            {res.actualDecision} ({res.findingsCount} finding(s))
                          </button>
                        ) : (
                          <span className="text-slate-500">Not run in this session</span>
                        )}
                      </td>
                      <td className="py-3 px-4 text-right whitespace-nowrap">
                        <button
                          type="button"
                          disabled={runningTrap}
                          onClick={() => handleRunTrapPack(tc.id)}
                          className="px-2.5 py-1 rounded border border-slate-700 text-slate-200 hover:border-cyan-400 hover:text-cyan-300 disabled:opacity-50"
                        >
                          Run Case
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
