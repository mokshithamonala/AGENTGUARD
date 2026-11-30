import {
  Activity,
  Bot,
  FileSearch,
  GitBranch,
  LayoutDashboard,
  Plug,
  ScrollText,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Sliders,
} from 'lucide-react';
import type { KillSwitchState, UserProfile } from '../types/security';

export type NavSection =
  | 'command'
  | 'repositories'
  | 'investigations'
  | 'vulnerabilities'
  | 'agents'
  | 'policies'
  | 'integrations'
  | 'audit'
  | 'settings';

interface SidebarProps {
  activeSection: NavSection;
  onSelectSection: (section: NavSection) => void;
  killSwitch: KillSwitchState | null;
  pendingApprovalsCount: number;
  user: UserProfile;
  onSignOut: () => void;
  onBackToLanding: () => void;
}

const NAV_ITEMS: Array<{
  id: NavSection;
  label: string;
  icon: typeof LayoutDashboard;
}> = [
  { id: 'command', label: 'Command Centre', icon: LayoutDashboard },
  { id: 'investigations', label: 'Investigations', icon: FileSearch },
  { id: 'repositories', label: 'Repository Intel', icon: GitBranch },
  { id: 'vulnerabilities', label: 'Vulnerabilities', icon: ShieldAlert },
  { id: 'agents', label: 'Agent Operations', icon: Bot },
  { id: 'policies', label: 'Security Policies', icon: Sliders },
  { id: 'integrations', label: 'Integrations', icon: Plug },
  { id: 'audit', label: 'Audit & Approvals', icon: ScrollText },
  { id: 'settings', label: 'Settings & Admin', icon: Settings },
];

export function Sidebar({
  activeSection,
  onSelectSection,
  killSwitch,
  pendingApprovalsCount,
  user,
  onSignOut,
  onBackToLanding,
}: SidebarProps) {
  return (
    <aside className="w-64 shrink-0 border-r border-slate-800/90 bg-[#0D1320] flex flex-col justify-between min-h-screen">
      <div>
        <div className="px-5 h-16 flex items-center justify-between border-b border-slate-800/90">
          <button
            type="button"
            onClick={onBackToLanding}
            className="flex items-center gap-2.5 text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 rounded"
          >
            <ShieldCheck className="w-5 h-5 text-cyan-400 shrink-0" />
            <span className="font-display font-bold tracking-tight text-base text-slate-100 whitespace-nowrap">
              AGENTGUARD
            </span>
          </button>
        </div>

        <nav className="p-3 space-y-0.5" aria-label="Primary security modules">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeSection === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onSelectSection(item.id)}
                className={`w-full flex items-center justify-between gap-2.5 px-3 py-2 rounded-md text-sm font-medium transition-colors whitespace-nowrap ${
                  active
                    ? 'bg-slate-800/90 text-cyan-300'
                    : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/40'
                }`}
              >
                <span className="flex items-center gap-2.5 min-w-0">
                  <Icon className="w-4 h-4 shrink-0" />
                  <span className="truncate">{item.label}</span>
                </span>
                {item.id === 'audit' && pendingApprovalsCount > 0 && (
                  <span className="font-mono tabular-nums text-xs text-amber-400">
                    {pendingApprovalsCount}
                  </span>
                )}
              </button>
            );
          })}
        </nav>
      </div>

      <div className="p-4 border-t border-slate-800/90 space-y-3">
        <div className="flex items-center justify-between text-xs">
          <span className="flex items-center gap-1.5 text-slate-400">
            <Activity className="w-3.5 h-3.5 text-slate-500" />
            Autonomy
          </span>
          <span
            className={`font-medium ${
              killSwitch?.active ? 'text-rose-400' : 'text-emerald-400'
            }`}
          >
            {killSwitch?.active ? 'Halted (Kill Switch)' : 'Operational'}
          </span>
        </div>

        <div className="pt-2 border-t border-slate-800/70">
          <p className="text-xs font-medium text-slate-200 truncate">{user.name}</p>
          <p className="text-xs text-slate-500 truncate mt-0.5">
            {user.role.replace('_', ' ')} · {user.organisationName}
          </p>
          <button
            type="button"
            onClick={onSignOut}
            className="mt-2.5 text-xs text-slate-400 hover:text-slate-200 transition-colors"
          >
            Sign out
          </button>
        </div>
      </div>
    </aside>
  );
}
