import { ArrowUpRight, OctagonAlert } from 'lucide-react';
import type { InvestigationRecord, OverviewStats } from '../types/security';
import type { NavSection } from './Sidebar';

interface CommandCentreViewProps {
  overview: OverviewStats | null;
  investigations: InvestigationRecord[];
  onOpenInvestigation: (id: string) => void;
  onNavigate: (section: NavSection) => void;
}

export function CommandCentreView({
  overview,
  investigations,
  onOpenInvestigation,
  onNavigate,
}: CommandCentreViewProps) {
  if (!overview) {
    return (
      <div className="space-y-4">
        <div className="h-24 bg-[#0F1623] border border-slate-800 rounded-lg animate-pulse" />
        <div className="h-64 bg-[#0F1623] border border-slate-800 rounded-lg animate-pulse" />
      </div>
    );
  }

  const totalOpenFindings =
    overview.findingsBySeverity.Critical +
    overview.findingsBySeverity.High +
    overview.findingsBySeverity.Medium +
    overview.findingsBySeverity.Low;

  return (
    <div className="space-y-6">
      {overview.killSwitch.active && (
        <div className="border border-rose-500/40 bg-rose-500/10 rounded-lg px-4 py-3 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 text-sm text-rose-200">
            <OctagonAlert className="w-4 h-4 text-rose-400 shrink-0" />
            <span>
              <strong>Kill Switch Active:</strong> Autonomous investigations and GitHub writes are
              halted ({overview.killSwitch.reason || 'emergency stop'}).
            </span>
          </div>
          <span className="font-mono text-xs text-rose-300">
            Activated by {overview.killSwitch.activatedBy || 'operator'}
          </span>
        </div>
      )}

      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-slate-50">Security Command Centre</h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Live SQLite metrics · {overview.liveInvestigationsCount} live investigation(s) ·{' '}
            {overview.demoInvestigationsCount} labeled demo seed(s)
          </p>
        </div>
        <button
          type="button"
          onClick={() => onNavigate('agents')}
          className="text-xs text-cyan-400 hover:text-cyan-300 font-medium inline-flex items-center gap-1 whitespace-nowrap"
        >
          Run Adversarial Trap Pack
          <ArrowUpRight className="w-3.5 h-3.5" />
        </button>
      </div>

      {/* Flat single-elevation KPI strip with hairline dividers */}
      <div className="grid grid-cols-2 lg:grid-cols-5 border border-slate-800 bg-[#0F1623] rounded-lg divide-y lg:divide-y-0 lg:divide-x divide-slate-800">
        <div className="p-4">
          <p className="text-xs text-slate-400">Repositories</p>
          <p className="font-mono tabular-nums text-2xl font-semibold text-slate-50 mt-1">
            {overview.totalRepositories}
          </p>
          <p className="text-xs text-slate-500 mt-1">Connected &amp; tracked</p>
        </div>
        <div className="p-4">
          <p className="text-xs text-slate-400">Investigations</p>
          <p className="font-mono tabular-nums text-2xl font-semibold text-slate-50 mt-1">
            {overview.completedInvestigations}
          </p>
          <p className="text-xs text-slate-500 mt-1">
            {overview.activeInvestigations} active · {overview.decisionsByOutcome.BLOCK} blocked
          </p>
        </div>
        <div className="p-4">
          <p className="text-xs text-slate-400">Open Findings</p>
          <p className="font-mono tabular-nums text-2xl font-semibold text-rose-400 mt-1">
            {totalOpenFindings}
          </p>
          <p className="text-xs text-slate-500 mt-1">
            {overview.findingsBySeverity.Critical} Critical · {overview.findingsBySeverity.High} High
          </p>
        </div>
        <div className="p-4">
          <p className="text-xs text-slate-400">Pending Approvals</p>
          <p className="font-mono tabular-nums text-2xl font-semibold text-amber-400 mt-1">
            {overview.pendingApprovals}
          </p>
          <p className="text-xs text-slate-500 mt-1">Human-gated actions</p>
        </div>
        <div className="p-4">
          <p className="text-xs text-slate-400">Integrations</p>
          <p className="font-mono tabular-nums text-2xl font-semibold text-emerald-400 mt-1">
            {overview.integrationsSummary.connected}
          </p>
          <p className="text-xs text-slate-500 mt-1">
            {overview.integrationsSummary.unconfigured} unconfigured
          </p>
        </div>
      </div>

      <div className="grid lg:grid-cols-12 gap-6">
        {/* Recent Investigations Table */}
        <div className="lg:col-span-8 border border-slate-800 bg-[#0F1623] rounded-lg overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between gap-4">
            <h2 className="text-sm font-semibold text-slate-100">Recent PR Investigations</h2>
            <button
              type="button"
              onClick={() => onNavigate('investigations')}
              className="text-xs text-cyan-400 hover:text-cyan-300 whitespace-nowrap"
            >
              View all
            </button>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800/80 text-slate-400 font-medium">
                  <th className="py-2.5 px-4">Pull Request</th>
                  <th className="py-2.5 px-3">Decision</th>
                  <th className="py-2.5 px-3 text-right">Findings</th>
                  <th className="py-2.5 px-3 text-right">Duration</th>
                  <th className="py-2.5 px-4 text-right">Source</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {investigations.slice(0, 8).map((inv) => {
                  const decision = inv.riskDecision?.outcome ?? 'REVIEW';
                  return (
                    <tr
                      key={inv.id}
                      onClick={() => onOpenInvestigation(inv.id)}
                      className="hover:bg-slate-800/40 cursor-pointer transition-colors"
                    >
                      <td className="py-2.5 px-4">
                        <p className="font-medium text-slate-100 truncate max-w-md">
                          {inv.prTitle}
                        </p>
                        <p className="text-slate-400 font-mono text-[11px] mt-0.5">
                          {inv.repositoryName} · #{inv.prNumber} · {inv.author}
                          {inv.isDemo ? ' · Demo seed' : ''}
                        </p>
                      </td>
                      <td className="py-2.5 px-3 whitespace-nowrap">
                        <span
                          className={`font-mono font-semibold ${
                            decision === 'BLOCK'
                              ? 'text-rose-400'
                              : decision === 'REVIEW'
                                ? 'text-amber-400'
                                : 'text-emerald-400'
                          }`}
                        >
                          {decision}
                        </span>
                      </td>
                      <td className="py-2.5 px-3 text-right font-mono tabular-nums text-slate-200">
                        {inv.findings.length}
                      </td>
                      <td className="py-2.5 px-3 text-right font-mono tabular-nums text-slate-400">
                        {inv.durationMs}ms
                      </td>
                      <td className="py-2.5 px-4 text-right text-slate-400 whitespace-nowrap">
                        {inv.triggerSource.replace('_', ' ')}
                      </td>
                    </tr>
                  );
                })}
                {investigations.length === 0 && (
                  <tr>
                    <td colSpan={5} className="py-8 text-center text-slate-400">
                      No investigations recorded yet.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Right Column: Severity Breakdown + Recent Security Events */}
        <div className="lg:col-span-4 space-y-6">
          <div className="border border-slate-800 bg-[#0F1623] rounded-lg p-4 space-y-3">
            <h2 className="text-sm font-semibold text-slate-100">Open Findings by Severity</h2>
            {(['Critical', 'High', 'Medium', 'Low'] as const).map((sev) => {
              const count = overview.findingsBySeverity[sev];
              const pct = totalOpenFindings > 0 ? Math.round((count / totalOpenFindings) * 100) : 0;
              const barColor =
                sev === 'Critical'
                  ? 'bg-rose-500'
                  : sev === 'High'
                    ? 'bg-amber-500'
                    : sev === 'Medium'
                      ? 'bg-violet-500'
                      : 'bg-cyan-500';
              return (
                <div key={sev} className="space-y-1">
                  <div className="flex items-center justify-between text-xs">
                    <span className="text-slate-300">{sev}</span>
                    <span className="font-mono tabular-nums text-slate-200">
                      {count} ({pct}%)
                    </span>
                  </div>
                  <div className="h-1.5 bg-slate-800 rounded-full overflow-hidden">
                    <div className={`h-full ${barColor}`} style={{ width: `${pct}%` }} />
                  </div>
                </div>
              );
            })}
          </div>

          <div className="border border-slate-800 bg-[#0F1623] rounded-lg overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between">
              <h2 className="text-sm font-semibold text-slate-100">Recent Audit Events</h2>
              <button
                type="button"
                onClick={() => onNavigate('audit')}
                className="text-xs text-cyan-400 hover:text-cyan-300"
              >
                Full log
              </button>
            </div>
            <div className="divide-y divide-slate-800/70 max-h-64 overflow-y-auto">
              {overview.recentEvents.slice(0, 6).map((evt) => (
                <div key={evt.id} className="px-4 py-2.5 text-xs">
                  <p className="text-slate-200 leading-snug">{evt.summary}</p>
                  <p className="text-[11px] font-mono text-slate-500 mt-1">
                    {evt.eventType} · {evt.actor}
                  </p>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
