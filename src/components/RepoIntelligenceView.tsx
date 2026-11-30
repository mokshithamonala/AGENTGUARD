import { useState } from 'react';
import { GitBranch, Plus, RefreshCw } from 'lucide-react';
import { api } from '../api/client';
import type { InvestigationRecord, RepositoryRecord } from '../types/security';
import { CodeGraphCanvas } from './CodeGraphCanvas';

interface RepoIntelligenceViewProps {
  repositories: RepositoryRecord[];
  investigations: InvestigationRecord[];
  onRefresh: () => Promise<void>;
  onOpenInvestigation: (id: string) => void;
}

export function RepoIntelligenceView({
  repositories,
  investigations,
  onRefresh,
  onOpenInvestigation,
}: RepoIntelligenceViewProps) {
  const [selectedRepoId, setSelectedRepoId] = useState<string>(repositories[0]?.id ?? '');
  const [fullName, setFullName] = useState('');
  const [defaultBranch, setDefaultBranch] = useState('main');
  const [language, setLanguage] = useState('TypeScript');
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  const selectedRepo =
    repositories.find((r) => r.id === selectedRepoId) ?? repositories[0] ?? null;

  const repoInvestigations = selectedRepo
    ? investigations.filter((i) => i.repositoryId === selectedRepo.id)
    : [];
  const latestWithGraph = repoInvestigations.find((i) => i.graphNodes.length > 0) ?? null;

  async function handleAddRepo(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setStatusMessage(null);
    try {
      const res = await api.createRepository({ fullName, defaultBranch, language });
      setFullName('');
      setSelectedRepoId(res.repository.id);
      setStatusMessage(`Repository ${res.repository.fullName} registered.`);
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to register repository.');
    }
  }

  async function handleIndexRepo(repoId: string) {
    setBusyId(repoId);
    setError(null);
    setStatusMessage(null);
    try {
      const res = await api.indexRepository(repoId);
      setStatusMessage(res.graphifyStatus.note);
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Indexing failed.');
    } finally {
      setBusyId(null);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-slate-50">Repository Intelligence</h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Track connected repositories, Graphify MCP indexing status, architectural call maps,
            and change-impact posture.
          </p>
        </div>
      </div>

      <form
        onSubmit={handleAddRepo}
        className="border border-slate-800 bg-[#0F1623] rounded-lg p-4 flex flex-wrap items-end gap-3"
      >
        <div className="flex-1 min-w-[220px]">
          <label className="block text-xs text-slate-400 mb-1">
            Register Repository (owner/repo)
          </label>
          <input
            type="text"
            required
            value={fullName}
            onChange={(e) => setFullName(e.target.value)}
            placeholder="acme-cloud/payments-service"
            className="w-full px-3 py-2 rounded-md bg-[#090D16] border border-slate-700 text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-400 font-mono"
          />
        </div>
        <div className="w-32">
          <label className="block text-xs text-slate-400 mb-1">Default Branch</label>
          <input
            type="text"
            value={defaultBranch}
            onChange={(e) => setDefaultBranch(e.target.value)}
            className="w-full px-3 py-2 rounded-md bg-[#090D16] border border-slate-700 text-xs text-slate-100 font-mono focus:outline-none focus:border-cyan-400"
          />
        </div>
        <div className="w-36">
          <label className="block text-xs text-slate-400 mb-1">Primary Language</label>
          <select
            value={language}
            onChange={(e) => setLanguage(e.target.value)}
            className="w-full px-3 py-2 rounded-md bg-[#090D16] border border-slate-700 text-xs text-slate-100 focus:outline-none focus:border-cyan-400"
          >
            <option value="TypeScript">TypeScript</option>
            <option value="Python">Python</option>
            <option value="Go">Go</option>
            <option value="YAML">YAML / IaC</option>
          </select>
        </div>
        <button
          type="submit"
          className="inline-flex items-center gap-1.5 px-4 py-2 rounded-md text-xs font-semibold bg-cyan-400 text-slate-950 hover:bg-cyan-300 transition-colors whitespace-nowrap"
        >
          <Plus className="w-3.5 h-3.5" />
          Connect Repo
        </button>
      </form>

      {statusMessage && (
        <p className="text-xs text-cyan-300 bg-cyan-500/10 border border-cyan-500/30 rounded-md px-4 py-2.5">
          {statusMessage}
        </p>
      )}
      {error && (
        <p className="text-xs text-rose-300 bg-rose-500/10 border border-rose-500/30 rounded-md px-4 py-2.5">
          {error}
        </p>
      )}

      <div className="border border-slate-800 bg-[#0F1623] rounded-lg overflow-x-auto">
        <table className="w-full text-left border-collapse text-xs">
          <thead>
            <tr className="border-b border-slate-800 text-slate-400 font-medium">
              <th className="py-2.5 px-4">Repository</th>
              <th className="py-2.5 px-3">Branch</th>
              <th className="py-2.5 px-3">Index Provider</th>
              <th className="py-2.5 px-3 text-right">Open Findings</th>
              <th className="py-2.5 px-3 text-right">Investigations</th>
              <th className="py-2.5 px-4 text-right">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {repositories.map((repo) => {
              const active = selectedRepo?.id === repo.id;
              return (
                <tr
                  key={repo.id}
                  onClick={() => setSelectedRepoId(repo.id)}
                  className={`cursor-pointer transition-colors ${
                    active ? 'bg-slate-800/60' : 'hover:bg-slate-800/30'
                  }`}
                >
                  <td className="py-3 px-4">
                    <span className="font-mono font-medium text-slate-100">{repo.fullName}</span>
                    <span className="text-slate-500 ml-2">
                      · {repo.language}
                      {repo.isDemo ? ' · Demo' : ''}
                    </span>
                  </td>
                  <td className="py-3 px-3 font-mono text-slate-400">
                    <span className="inline-flex items-center gap-1">
                      <GitBranch className="w-3 h-3" />
                      {repo.defaultBranch}
                    </span>
                  </td>
                  <td className="py-3 px-3 font-mono">
                    <span
                      className={
                        repo.indexProvider === 'graphify-mcp'
                          ? 'text-emerald-400'
                          : repo.indexProvider === 'local-static'
                            ? 'text-cyan-400'
                            : 'text-slate-400'
                      }
                    >
                      {repo.indexProvider}
                    </span>
                    <span className="text-slate-500"> · {repo.indexStatus}</span>
                  </td>
                  <td className="py-3 px-3 text-right font-mono tabular-nums">
                    <span
                      className={
                        repo.openFindingsCount > 0 ? 'text-rose-400 font-semibold' : 'text-emerald-400'
                      }
                    >
                      {repo.openFindingsCount}
                    </span>
                  </td>
                  <td className="py-3 px-3 text-right font-mono tabular-nums text-slate-300">
                    {repo.investigationsCount}
                  </td>
                  <td className="py-3 px-4 text-right">
                    <button
                      type="button"
                      disabled={busyId === repo.id}
                      onClick={(e) => {
                        e.stopPropagation();
                        handleIndexRepo(repo.id);
                      }}
                      className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded border border-slate-700 text-slate-200 hover:border-cyan-400 hover:text-cyan-300 disabled:opacity-50 whitespace-nowrap"
                    >
                      <RefreshCw
                        className={`w-3 h-3 ${busyId === repo.id ? 'animate-spin' : ''}`}
                      />
                      {busyId === repo.id ? 'Indexing…' : 'Index via Graphify'}
                    </button>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {selectedRepo && (
        <div className="border border-slate-800 bg-[#0F1623] rounded-lg p-5 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div>
              <h2 className="text-sm font-semibold text-slate-100 font-mono">
                {selectedRepo.fullName}
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">
                {repoInvestigations.length} recorded investigation(s) · Latest architecture &amp;
                taint-impact map
              </p>
            </div>
            {latestWithGraph && (
              <button
                type="button"
                onClick={() => onOpenInvestigation(latestWithGraph.id)}
                className="text-xs text-cyan-400 hover:text-cyan-300 font-medium whitespace-nowrap"
              >
                Open PR #{latestWithGraph.prNumber} Workspace
              </button>
            )}
          </div>

          {latestWithGraph ? (
            <CodeGraphCanvas
              nodes={latestWithGraph.graphNodes}
              edges={latestWithGraph.graphEdges}
              statusNote={latestWithGraph.graphifyStatusNote}
            />
          ) : (
            <p className="text-xs text-slate-400 py-6 text-center border border-slate-800 rounded-lg bg-[#090D16]">
              No pull request investigations have been run on {selectedRepo.fullName} yet. Click
              &ldquo;New Investigation&rdquo; to inspect a diff on this repository.
            </p>
          )}
        </div>
      )}
    </div>
  );
}
