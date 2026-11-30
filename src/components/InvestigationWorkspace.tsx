import { useEffect, useState } from 'react';
import {
  Check,
  Copy,
  Download,
  GitPullRequest,
  Play,
  ShieldCheck,
  UserCheck,
} from 'lucide-react';
import { api } from '../api/client';
import type {
  FindingClassification,
  InvestigationRecord,
} from '../types/security';
import { CodeGraphCanvas } from './CodeGraphCanvas';

interface InvestigationWorkspaceProps {
  investigations: InvestigationRecord[];
  selectedId: string | null;
  onSelectId: (id: string) => void;
  onRefresh: () => Promise<void>;
  onNotify: (msg: string) => void;
}

type WorkspaceTab = 'findings' | 'graph' | 'agents' | 'diff';

export function InvestigationWorkspace({
  investigations,
  selectedId,
  onSelectId,
  onRefresh,
  onNotify,
}: InvestigationWorkspaceProps) {
  const [tab, setTab] = useState<WorkspaceTab>('findings');
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [rerunning, setRerunning] = useState(false);
  const [requestingApproval, setRequestingApproval] = useState(false);

  const active =
    investigations.find((i) => i.id === selectedId) ?? investigations[0] ?? null;

  useEffect(() => {
    setSelectedFindingId(active?.findings[0]?.id ?? null);
  }, [active?.id]);

  if (!active) {
    return (
      <div className="border border-slate-800 bg-[#0F1623] rounded-lg p-10 text-center space-y-2">
        <p className="text-sm font-medium text-slate-200">No investigations available</p>
        <p className="text-xs text-slate-400">
          Start a new Pull Request investigation or trigger a GitHub webhook event.
        </p>
      </div>
    );
  }

  const selectedFinding =
    active.findings.find((f) => f.id === selectedFindingId) ?? active.findings[0] ?? null;
  const decision = active.riskDecision?.outcome ?? 'REVIEW';

  async function handleRerun() {
    if (!active) return;
    setRerunning(true);
    try {
      const res = await api.rerunInvestigation(active.id);
      await onRefresh();
      onSelectId(res.investigation.id);
      onNotify(
        `Re-ran 15-agent investigation on PR #${res.investigation.prNumber} → ${res.investigation.riskDecision?.outcome ?? 'REVIEW'}`
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Re-run failed.');
    } finally {
      setRerunning(false);
    }
  }

  async function handleRequestGithubReviewApproval() {
    if (!active) return;
    setRequestingApproval(true);
    try {
      await api.createApproval({
        jobId: active.id,
        repositoryName: active.repositoryName,
        actionType: 'github_post_review',
        title: `Publish ${decision} review on ${active.repositoryName} PR #${active.prNumber}`,
        targetRef: `PR #${active.prNumber} (${active.commitSha})`,
        payload: {
          prNumber: active.prNumber,
          commitSha: active.commitSha,
          decision,
          findingsCount: active.findings.length,
          traceId: active.traceId,
        },
      });
      await onRefresh();
      onNotify(
        'Created SHA-256 bound human approval request in Audit & Approvals Centre.'
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Could not create approval request.');
    } finally {
      setRequestingApproval(false);
    }
  }

  async function handleTriage(
    findingId: string,
    patch: { classification?: FindingClassification; patched?: boolean }
  ) {
    try {
      await api.triageFinding(findingId, patch);
      await onRefresh();
      onNotify(`Updated finding ${findingId}.`);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Triage update failed.');
    }
  }

  function handleExportJson() {
    if (!active) return;
    const blob = new Blob([JSON.stringify(active, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `agentguard-${active.traceId}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  async function handleCopy(text: string, id: string) {
    await navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1600);
  }

  return (
    <div className="grid lg:grid-cols-12 gap-6 items-start">
      {/* Left Queue Column */}
      <div className="lg:col-span-3 border border-slate-800 bg-[#0F1623] rounded-lg overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-800">
          <h2 className="text-xs font-semibold text-slate-200">
            Investigation Queue ({investigations.length})
          </h2>
        </div>
        <div className="divide-y divide-slate-800/70 max-h-[720px] overflow-y-auto">
          {investigations.map((inv) => {
            const isSelected = inv.id === active.id;
            const dec = inv.riskDecision?.outcome ?? 'REVIEW';
            return (
              <button
                key={inv.id}
                type="button"
                onClick={() => onSelectId(inv.id)}
                className={`w-full text-left px-4 py-3 transition-colors ${
                  isSelected ? 'bg-slate-800/80' : 'hover:bg-slate-800/35'
                }`}
              >
                <div className="flex items-center justify-between gap-2 text-[11px] font-mono">
                  <span className="text-slate-400 truncate">
                    #{inv.prNumber} · {inv.repositoryName.split('/').pop()}
                  </span>
                  <span
                    className={`font-semibold shrink-0 ${
                      dec === 'BLOCK'
                        ? 'text-rose-400'
                        : dec === 'REVIEW'
                          ? 'text-amber-400'
                          : 'text-emerald-400'
                    }`}
                  >
                    {dec}
                  </span>
                </div>
                <p className="text-xs font-medium text-slate-100 mt-1 line-clamp-2">
                  {inv.prTitle}
                </p>
                <p className="text-[11px] text-slate-500 mt-1">
                  {inv.findings.length} finding(s)
                  {inv.isDemo ? ' · Demo seed' : ` · ${inv.triggerSource.replace('_', ' ')}`}
                </p>
              </button>
            );
          })}
        </div>
      </div>

      {/* Main Investigation Detail Column */}
      <div className="lg:col-span-9 space-y-5">
        <div className="border border-slate-800 bg-[#0F1623] rounded-lg p-5 space-y-4">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div className="space-y-1.5 min-w-0">
              <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400 font-mono">
                <GitPullRequest className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                <span className="text-slate-200">{active.repositoryName}</span>
                <span>·</span>
                <span>PR #{active.prNumber}</span>
                <span>·</span>
                <span>
                  {active.branchFrom} → {active.branchTo}
                </span>
                <span>·</span>
                <span>{active.commitSha}</span>
                <span>·</span>
                <span>{active.traceId}</span>
                {active.isDemo && (
                  <>
                    <span>·</span>
                    <span className="text-violet-400">Demo seed</span>
                  </>
                )}
              </div>
              <h1 className="text-lg font-bold text-slate-50">{active.prTitle}</h1>
              <p className="text-xs text-slate-400">
                Author: {active.author} · {active.filesChanged} file(s) · +{active.linesAdded} / -
                {active.linesRemoved} · {active.durationMs}ms
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={handleRerun}
                disabled={rerunning}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-slate-700 bg-[#141C2B] text-xs font-medium text-slate-200 hover:border-cyan-400 disabled:opacity-50 whitespace-nowrap"
              >
                <Play className="w-3.5 h-3.5" />
                {rerunning ? 'Running…' : 'Re-run Investigation'}
              </button>
              <button
                type="button"
                onClick={handleRequestGithubReviewApproval}
                disabled={requestingApproval}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-cyan-500/40 bg-cyan-500/10 text-xs font-medium text-cyan-300 hover:bg-cyan-500/20 disabled:opacity-50 whitespace-nowrap"
              >
                <UserCheck className="w-3.5 h-3.5" />
                Request PR Review Approval
              </button>
              <button
                type="button"
                onClick={handleExportJson}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-slate-700 text-xs font-medium text-slate-300 hover:text-slate-100 whitespace-nowrap"
              >
                <Download className="w-3.5 h-3.5" />
                Export JSON
              </button>
            </div>
          </div>

          {active.riskDecision && (
            <div className="border-t border-slate-800/90 pt-4 flex flex-wrap items-start justify-between gap-4">
              <div className="space-y-1 max-w-3xl">
                <p className="text-xs font-mono">
                  Risk Decision:{' '}
                  <span
                    className={`font-bold ${
                      decision === 'BLOCK'
                        ? 'text-rose-400'
                        : decision === 'REVIEW'
                          ? 'text-amber-400'
                          : 'text-emerald-400'
                    }`}
                  >
                    {decision}
                  </span>
                  <span className="text-slate-500"> · {active.riskDecision.policySnapshot}</span>
                  {active.riskDecision.promptInjectionDetected && (
                    <span className="text-rose-400"> · Adversarial Prompt Injection Contained</span>
                  )}
                </p>
                <p className="text-xs text-slate-300 leading-relaxed">
                  {active.riskDecision.rationale}
                </p>
              </div>
              <div className="text-[11px] font-mono text-slate-400 space-y-0.5 text-right">
                <p>Gemini: {active.geminiUsed ? active.geminiModel : 'Deterministic fallback'}</p>
                <p>Auto-merge: Disabled by policy</p>
              </div>
            </div>
          )}

          {/* Segmented Tab Controls */}
          <div className="flex flex-wrap items-center gap-1 p-1 bg-[#090D16] border border-slate-800 rounded-md w-fit">
            {(
              [
                ['findings', `Findings & Remediation (${active.findings.length})`],
                ['graph', `Code Graph (${active.graphNodes.length})`],
                ['agents', `Specialist Agents (${active.agentTasks.length})`],
                ['diff', 'Full Diff'],
              ] as Array<[WorkspaceTab, string]>
            ).map(([key, label]) => (
              <button
                key={key}
                type="button"
                onClick={() => setTab(key)}
                className={`px-3 py-1.5 rounded text-xs font-medium transition-colors whitespace-nowrap ${
                  tab === key
                    ? 'bg-slate-800 text-cyan-300'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        {/* Tab 1: Findings & Remediation */}
        {tab === 'findings' && (
          <div className="space-y-4">
            {active.findings.length === 0 ? (
              <div className="border border-slate-800 bg-[#0F1623] rounded-lg p-8 flex items-center gap-4">
                <ShieldCheck className="w-8 h-8 text-emerald-400 shrink-0" />
                <div>
                  <h3 className="text-sm font-semibold text-slate-100">
                    No Security Policy Violations Identified
                  </h3>
                  <p className="text-xs text-slate-400 mt-1">
                    All 15 specialist agents completed deterministic verification with zero
                    blocking or review-threshold findings.
                  </p>
                </div>
              </div>
            ) : (
              <div className="grid lg:grid-cols-12 gap-5 items-start">
                <div className="lg:col-span-4 border border-slate-800 bg-[#0F1623] rounded-lg divide-y divide-slate-800/70 overflow-hidden">
                  {active.findings.map((finding) => {
                    const isSelected = selectedFinding?.id === finding.id;
                    return (
                      <button
                        key={finding.id}
                        type="button"
                        onClick={() => setSelectedFindingId(finding.id)}
                        className={`w-full text-left p-3.5 transition-colors ${
                          isSelected ? 'bg-slate-800/80' : 'hover:bg-slate-800/35'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2 text-[11px] font-mono">
                          <span
                            className={`font-semibold ${
                              finding.severity === 'Critical'
                                ? 'text-rose-400'
                                : finding.severity === 'High'
                                  ? 'text-amber-400'
                                  : 'text-violet-400'
                            }`}
                          >
                            {finding.severity}
                          </span>
                          <span className="text-slate-500">
                            {finding.cwe}
                            {finding.patched ? ' · Patched' : ''}
                          </span>
                        </div>
                        <p className="text-xs font-medium text-slate-100 mt-1 leading-snug">
                          {finding.title}
                        </p>
                        <p className="text-[11px] font-mono text-slate-400 mt-1 truncate">
                          {finding.filePath}:{finding.startLine}
                        </p>
                        <p className="text-[11px] text-slate-500 mt-0.5">
                          {finding.classification} · {finding.sourceScanner}
                        </p>
                      </button>
                    );
                  })}
                </div>

                {selectedFinding && (
                  <div className="lg:col-span-8 border border-slate-800 bg-[#0F1623] rounded-lg p-5 space-y-5">
                    <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-800 pb-4">
                      <div className="space-y-1">
                        <p className="text-xs font-mono text-slate-400">
                          {selectedFinding.id} · {selectedFinding.ruleId} · {selectedFinding.cwe}
                          {selectedFinding.cve ? ` · ${selectedFinding.cve}` : ''} ·{' '}
                          {selectedFinding.owasp}
                        </p>
                        <h3 className="text-base font-semibold text-slate-100">
                          {selectedFinding.title}
                        </h3>
                        <p className="text-xs text-slate-400 font-mono">
                          {selectedFinding.filePath}:{selectedFinding.startLine} · Confidence:{' '}
                          {selectedFinding.confidence} · {selectedFinding.classification}
                        </p>
                      </div>

                      <div className="flex flex-wrap items-center gap-2">
                        <button
                          type="button"
                          onClick={() =>
                            handleTriage(selectedFinding.id, {
                              patched: !selectedFinding.patched,
                            })
                          }
                          className={`px-3 py-1.5 rounded text-xs font-medium border transition-colors whitespace-nowrap ${
                            selectedFinding.patched
                              ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
                              : 'border-slate-700 text-slate-200 hover:border-emerald-400'
                          }`}
                        >
                          {selectedFinding.patched ? 'Marked Patched' : 'Mark Patched'}
                        </button>
                        <select
                          aria-label="Finding classification"
                          value={selectedFinding.classification}
                          onChange={(e) =>
                            handleTriage(selectedFinding.id, {
                              classification: e.target.value as FindingClassification,
                            })
                          }
                          className="px-2.5 py-1.5 rounded bg-[#090D16] border border-slate-700 text-xs text-slate-200 focus:outline-none focus:border-cyan-400"
                        >
                          <option value="Confirmed Finding">Confirmed Finding</option>
                          <option value="Scanner-Reported">Scanner-Reported</option>
                          <option value="Model-Suggested">Model-Suggested</option>
                          <option value="Unverified Hypothesis">Unverified Hypothesis</option>
                          <option value="False Positive">False Positive</option>
                          <option value="Accepted Risk">Accepted Risk</option>
                        </select>
                      </div>
                    </div>

                    <div className="grid sm:grid-cols-2 gap-4 text-xs">
                      <div className="space-y-1">
                        <p className="font-medium text-slate-300">Evidence &amp; Verification</p>
                        <p className="text-slate-400 leading-relaxed">
                          {selectedFinding.evidenceSummary}
                        </p>
                        <p className="text-[11px] font-mono text-cyan-400/90 pt-1">
                          {selectedFinding.verificationMethod}
                        </p>
                      </div>
                      <div className="space-y-1">
                        <p className="font-medium text-slate-300">Security Impact</p>
                        <p className="text-slate-400 leading-relaxed">
                          {selectedFinding.impactSummary}
                        </p>
                      </div>
                    </div>

                    {selectedFinding.taintTrace.length > 0 && (
                      <div className="space-y-2 border-t border-slate-800 pt-4">
                        <p className="text-xs font-medium text-slate-300">
                          Verified Evidence &amp; Taint Trace
                        </p>
                        <div className="space-y-2">
                          {selectedFinding.taintTrace.map((step) => (
                            <div
                              key={`${step.order}-${step.line}`}
                              className="flex items-start gap-3 text-xs bg-[#090D16] border border-slate-800/80 rounded px-3 py-2"
                            >
                              <span className="font-mono text-cyan-400 shrink-0">
                                {String(step.order).padStart(2, '0')}
                              </span>
                              <div className="min-w-0">
                                <p className="text-slate-200 font-medium">
                                  {step.role}{' '}
                                  <span className="font-mono text-slate-400 font-normal">
                                    · {step.filePath}:{step.line} ({step.symbol})
                                  </span>
                                </p>
                                <p className="text-slate-400 mt-0.5 break-words">{step.detail}</p>
                              </div>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}

                    <div className="space-y-3 border-t border-slate-800 pt-4">
                      <div>
                        <p className="text-xs font-medium text-rose-300 mb-1.5">
                          Vulnerable Code Evidence
                        </p>
                        <pre className="p-3 rounded-md bg-[#090D16] border border-rose-500/25 text-xs font-mono text-slate-200 overflow-x-auto leading-relaxed">
                          {selectedFinding.vulnerableSnippet}
                        </pre>
                      </div>

                      <div>
                        <div className="flex items-center justify-between mb-1.5">
                          <p className="text-xs font-medium text-emerald-300">
                            Evidence-Backed Remediation Patch
                          </p>
                          <button
                            type="button"
                            onClick={() =>
                              handleCopy(selectedFinding.remediatedSnippet, selectedFinding.id)
                            }
                            className="inline-flex items-center gap-1 text-xs text-slate-400 hover:text-cyan-300"
                          >
                            {copiedId === selectedFinding.id ? (
                              <>
                                <Check className="w-3.5 h-3.5 text-emerald-400" />
                                Copied
                              </>
                            ) : (
                              <>
                                <Copy className="w-3.5 h-3.5" />
                                Copy Patch
                              </>
                            )}
                          </button>
                        </div>
                        <pre className="p-3 rounded-md bg-[#090D16] border border-emerald-500/25 text-xs font-mono text-emerald-100/90 overflow-x-auto leading-relaxed">
                          {selectedFinding.remediatedSnippet}
                        </pre>
                        <p className="text-xs text-slate-400 mt-2 leading-relaxed">
                          {selectedFinding.remediationSteps}
                        </p>
                      </div>
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>
        )}

        {/* Tab 2: Code Relationship Graph */}
        {tab === 'graph' && (
          <div className="border border-slate-800 bg-[#0F1623] rounded-lg p-5">
            <CodeGraphCanvas
              nodes={active.graphNodes}
              edges={active.graphEdges}
              statusNote={active.graphifyStatusNote}
            />
          </div>
        )}

        {/* Tab 3: Specialist Agents & Tool Executions */}
        {tab === 'agents' && (
          <div className="space-y-5">
            <div className="border border-slate-800 bg-[#0F1623] rounded-lg p-4 grid md:grid-cols-3 gap-4 text-xs">
              <div>
                <p className="text-slate-400 font-medium">Gemini Reasoning Status</p>
                <p className="text-slate-200 mt-1">{active.geminiStatusNote}</p>
              </div>
              <div>
                <p className="text-slate-400 font-medium">Graphify Code Intelligence</p>
                <p className="text-slate-200 mt-1">{active.graphifyStatusNote}</p>
              </div>
              <div>
                <p className="text-slate-400 font-medium">Keenable / OSV.dev Intel</p>
                <p className="text-slate-200 mt-1">{active.keenableStatusNote}</p>
              </div>
            </div>

            <div className="border border-slate-800 bg-[#0F1623] rounded-lg overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400 font-medium">
                    <th className="py-2.5 px-4">Specialist Agent</th>
                    <th className="py-2.5 px-3">Status</th>
                    <th className="py-2.5 px-3 text-right">Findings</th>
                    <th className="py-2.5 px-3 text-right">Duration</th>
                    <th className="py-2.5 px-4">Execution Summary</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {active.agentTasks.map((task) => (
                    <tr key={task.id} className="hover:bg-slate-800/30">
                      <td className="py-2.5 px-4">
                        <p className="font-medium text-slate-100">{task.agentName}</p>
                        <p className="text-[11px] font-mono text-slate-500">
                          {task.permissions.join(', ')}
                        </p>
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
                      <td className="py-2.5 px-3 text-right font-mono tabular-nums text-slate-200">
                        {task.findingsProduced}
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
          </div>
        )}

        {/* Tab 4: Full Unified Diff */}
        {tab === 'diff' && (
          <div className="border border-slate-800 bg-[#0B111E] rounded-lg overflow-hidden">
            <div className="px-4 py-2.5 border-b border-slate-800 flex items-center justify-between text-xs font-mono text-slate-400">
              <span>
                {active.repositoryName} · PR #{active.prNumber} ({active.commitSha})
              </span>
              <span>
                +{active.linesAdded} / -{active.linesRemoved}
              </span>
            </div>
            <div className="p-4 overflow-x-auto font-mono text-xs leading-relaxed">
              {active.diffText.split('\n').map((line, idx) => {
                const isAdd = line.startsWith('+') && !line.startsWith('+++');
                const isDel = line.startsWith('-') && !line.startsWith('---');
                const isHeader =
                  line.startsWith('@@') || line.startsWith('+++') || line.startsWith('---');
                return (
                  <div
                    key={idx}
                    className={`px-2 py-0.5 whitespace-pre ${
                      isAdd
                        ? 'bg-emerald-500/10 text-emerald-200'
                        : isDel
                          ? 'bg-rose-500/10 text-rose-300'
                          : isHeader
                            ? 'text-cyan-400 bg-slate-800/40'
                            : 'text-slate-300'
                    }`}
                  >
                    <span className="inline-block w-8 text-slate-600 select-none tabular-nums">
                      {idx + 1}
                    </span>
                    {line}
                  </div>
                );
              })}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
