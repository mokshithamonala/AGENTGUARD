import { OctagonAlert, Plus, ShieldOff } from 'lucide-react';
import type { KillSwitchState } from '../types/security';
import type { NavSection } from './Sidebar';

interface TopBarProps {
  activeSection: NavSection;
  breadcrumbDetail?: string;
  killSwitch: KillSwitchState | null;
  onToggleKillSwitch: () => void;
  onOpenNewInvestigation: () => void;
}

const SECTION_TITLES: Record<NavSection, string> = {
  command: 'Security Command Centre',
  repositories: 'Repository Intelligence',
  investigations: 'Investigation Workspace',
  vulnerabilities: 'Vulnerability Intelligence Centre',
  agents: 'Agent Operations Centre',
  policies: 'Security Policy Centre',
  integrations: 'Integrations Centre',
  audit: 'Audit & Approvals Centre',
  settings: 'Settings & Administration',
};

export function TopBar({
  activeSection,
  breadcrumbDetail,
  killSwitch,
  onToggleKillSwitch,
  onOpenNewInvestigation,
}: TopBarProps) {
  const halted = Boolean(killSwitch?.active);

  return (
    <header className="h-16 px-6 border-b border-slate-800/90 bg-[#0D1320] flex items-center justify-between gap-6 shrink-0">
      <div className="flex items-center gap-2 text-sm min-w-0">
        <span className="text-slate-500 whitespace-nowrap">AGENTGUARD</span>
        <span className="text-slate-600">/</span>
        <span className="font-medium text-slate-100 whitespace-nowrap">
          {SECTION_TITLES[activeSection]}
        </span>
        {breadcrumbDetail && (
          <>
            <span className="text-slate-600">/</span>
            <span className="text-slate-400 font-mono text-xs truncate">{breadcrumbDetail}</span>
          </>
        )}
      </div>

      <div className="flex items-center gap-3 shrink-0">
        <button
          type="button"
          onClick={onToggleKillSwitch}
          className={`flex items-center gap-2 px-3.5 py-2 rounded-md text-xs font-medium border transition-colors whitespace-nowrap shrink-0 ${
            halted
              ? 'border-rose-500/50 bg-rose-500/15 text-rose-300 hover:bg-rose-500/25'
              : 'border-slate-700 bg-[#141C2B] text-slate-200 hover:border-rose-500/40 hover:text-rose-300'
          }`}
        >
          {halted ? (
            <ShieldOff className="w-3.5 h-3.5 shrink-0" />
          ) : (
            <OctagonAlert className="w-3.5 h-3.5 shrink-0" />
          )}
          {halted ? 'Resume Operations' : 'Kill Switch'}
        </button>

        <button
          type="button"
          onClick={onOpenNewInvestigation}
          disabled={halted}
          className="flex items-center gap-1.5 px-4 py-2 rounded-md text-xs font-semibold bg-cyan-400 text-slate-950 hover:bg-cyan-300 disabled:opacity-40 disabled:cursor-not-allowed transition-colors whitespace-nowrap shrink-0"
        >
          <Plus className="w-3.5 h-3.5 shrink-0" />
          New Investigation
        </button>
      </div>
    </header>
  );
}
