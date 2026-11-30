import { useCallback, useEffect, useState } from 'react';
import { api, setAuthToken } from './api/client';
import { AgentOperationsView } from './components/AgentOperationsView';
import { AuditCentreView } from './components/AuditCentreView';
import { CommandCentreView } from './components/CommandCentreView';
import { IntegrationsView } from './components/IntegrationsView';
import { InvestigationWorkspace } from './components/InvestigationWorkspace';
import { LandingPage } from './components/LandingPage';
import { NewInvestigationModal } from './components/NewInvestigationModal';
import { RepoIntelligenceView } from './components/RepoIntelligenceView';
import { SecurityPolicyView } from './components/SecurityPolicyView';
import { SettingsAdminView } from './components/SettingsAdminView';
import { Sidebar, type NavSection } from './components/Sidebar';
import { TopBar } from './components/TopBar';
import { VulnerabilityCentreView } from './components/VulnerabilityCentreView';
import type {
  ApprovalRecord,
  AuditEventRecord,
  FindingRecord,
  IntegrationHealthRecord,
  InvestigationRecord,
  KillSwitchState,
  OverviewStats,
  RepositoryRecord,
  SecurityPolicyRecord,
  UserProfile,
} from './types/security';

export default function App() {
  const [user, setUser] = useState<UserProfile | null>(null);
  const [section, setSection] = useState<NavSection>('command');
  const [selectedInvestigationId, setSelectedInvestigationId] = useState<string | null>(null);
  const [newModalOpen, setNewModalOpen] = useState(false);
  const [killSwitchDialogOpen, setKillSwitchDialogOpen] = useState(false);
  const [killSwitchReason, setKillSwitchReason] = useState('');
  const [toast, setToast] = useState<string | null>(null);

  const [overview, setOverview] = useState<OverviewStats | null>(null);
  const [repositories, setRepositories] = useState<RepositoryRecord[]>([]);
  const [investigations, setInvestigations] = useState<InvestigationRecord[]>([]);
  const [findings, setFindings] = useState<FindingRecord[]>([]);
  const [policies, setPolicies] = useState<SecurityPolicyRecord[]>([]);
  const [approvals, setApprovals] = useState<ApprovalRecord[]>([]);
  const [integrations, setIntegrations] = useState<IntegrationHealthRecord[]>([]);
  const [auditEvents, setAuditEvents] = useState<AuditEventRecord[]>([]);
  const [killSwitch, setKillSwitch] = useState<KillSwitchState | null>(null);

  const notify = useCallback((msg: string) => {
    setToast(msg);
    setTimeout(() => {
      setToast((current) => (current === msg ? null : current));
    }, 4500);
  }, []);

  const refreshWorkspace = useCallback(async () => {
    if (!user) return;
    try {
      const [ov, repos, invs, fnds, pols, apps, ints, aud, ks] = await Promise.all([
        api.overview(),
        api.repositories(),
        api.investigations(),
        api.findings(),
        api.policies(),
        api.approvals(),
        api.integrationsHealth(),
        api.auditEvents(),
        api.killSwitch(),
      ]);
      setOverview(ov);
      setRepositories(repos.repositories);
      setInvestigations(invs.investigations);
      setFindings(fnds.findings);
      setPolicies(pols.policies);
      setApprovals(apps.approvals);
      setIntegrations(ints.integrations);
      setAuditEvents(aud.events);
      setKillSwitch(ks.killSwitch);
      setSelectedInvestigationId((prev) => prev ?? invs.investigations[0]?.id ?? null);
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Failed to synchronize workspace state.');
    }
  }, [user, notify]);

  useEffect(() => {
    if (user) {
      refreshWorkspace();
    }
  }, [user, refreshWorkspace]);

  async function handleSignOut() {
    try {
      await api.logout();
    } catch {
      // ignore sign-out transport errors
    }
    setAuthToken(null);
    setUser(null);
  }

  async function handleConfirmKillSwitch(e: React.FormEvent) {
    e.preventDefault();
    const nextActive = !(killSwitch?.active ?? false);
    try {
      const res = await api.setKillSwitch({
        active: nextActive,
        reason:
          killSwitchReason.trim() ||
          (nextActive ? 'Emergency autonomous halt initiated by operator' : 'Resumed operations'),
      });
      setKillSwitch(res.killSwitch);
      setKillSwitchDialogOpen(false);
      setKillSwitchReason('');
      await refreshWorkspace();
      notify(
        res.killSwitch.active
          ? 'Backend Kill Switch ACTIVATED. All autonomous operations halted.'
          : 'Backend Kill Switch deactivated. Autonomous operations resumed.'
      );
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Kill switch update failed.');
    }
  }

  function handleOpenInvestigation(id: string) {
    setSelectedInvestigationId(id);
    setSection('investigations');
  }

  if (!user) {
    return <LandingPage onAuthenticated={(authedUser) => setUser(authedUser)} />;
  }

  const pendingApprovalsCount = approvals.filter((a) => a.status === 'pending').length;
  const activeInv = investigations.find((i) => i.id === selectedInvestigationId);

  return (
    <div className="min-h-screen bg-[#090D16] text-slate-100 flex">
      <Sidebar
        activeSection={section}
        onSelectSection={setSection}
        killSwitch={killSwitch}
        pendingApprovalsCount={pendingApprovalsCount}
        user={user}
        onSignOut={handleSignOut}
        onBackToLanding={() => setSection('command')}
      />

      <div className="flex-1 min-w-0 flex flex-col">
        <TopBar
          activeSection={section}
          breadcrumbDetail={
            section === 'investigations' && activeInv
              ? `${activeInv.repositoryName} #${activeInv.prNumber}`
              : undefined
          }
          killSwitch={killSwitch}
          onToggleKillSwitch={() => setKillSwitchDialogOpen(true)}
          onOpenNewInvestigation={() => setNewModalOpen(true)}
        />

        {toast && (
          <div className="px-6 pt-3">
            <div className="border border-cyan-500/30 bg-cyan-500/10 text-cyan-200 rounded-md px-4 py-2 text-xs flex items-center justify-between gap-4">
              <span>{toast}</span>
              <button
                type="button"
                onClick={() => setToast(null)}
                className="text-cyan-300 hover:text-white text-xs"
              >
                Dismiss
              </button>
            </div>
          </div>
        )}

        <main className="flex-1 p-6 max-w-[1480px] w-full mx-auto">
          {section === 'command' && (
            <CommandCentreView
              overview={overview}
              investigations={investigations}
              onOpenInvestigation={handleOpenInvestigation}
              onNavigate={setSection}
            />
          )}

          {section === 'repositories' && (
            <RepoIntelligenceView
              repositories={repositories}
              investigations={investigations}
              onRefresh={refreshWorkspace}
              onOpenInvestigation={handleOpenInvestigation}
            />
          )}

          {section === 'investigations' && (
            <InvestigationWorkspace
              investigations={investigations}
              selectedId={selectedInvestigationId}
              onSelectId={setSelectedInvestigationId}
              onRefresh={refreshWorkspace}
              onNotify={notify}
            />
          )}

          {section === 'vulnerabilities' && (
            <VulnerabilityCentreView
              findings={findings}
              onOpenInvestigation={handleOpenInvestigation}
            />
          )}

          {section === 'agents' && (
            <AgentOperationsView
              onOpenInvestigation={handleOpenInvestigation}
              onRefreshAll={refreshWorkspace}
            />
          )}

          {section === 'policies' && (
            <SecurityPolicyView
              policies={policies}
              onRefresh={refreshWorkspace}
              onNotify={notify}
            />
          )}

          {section === 'integrations' && (
            <IntegrationsView integrations={integrations} onRefresh={refreshWorkspace} />
          )}

          {section === 'audit' && (
            <AuditCentreView
              approvals={approvals}
              events={auditEvents}
              onRefresh={refreshWorkspace}
              onNotify={notify}
            />
          )}

          {section === 'settings' && (
            <SettingsAdminView
              killSwitch={killSwitch}
              onToggleKillSwitch={() => setKillSwitchDialogOpen(true)}
              onNotify={notify}
            />
          )}
        </main>
      </div>

      <NewInvestigationModal
        open={newModalOpen}
        onClose={() => setNewModalOpen(false)}
        onCreated={async (created) => {
          await refreshWorkspace();
          setSelectedInvestigationId(created.id);
          setSection('investigations');
          notify(
            `Investigation ${created.traceId} completed → ${created.riskDecision?.outcome ?? 'REVIEW'} (${created.findings.length} finding(s)).`
          );
        }}
      />

      {killSwitchDialogOpen && (
        <div
          className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4"
          role="dialog"
          aria-modal="true"
          aria-labelledby="kill-switch-dialog-title"
        >
          <form
            onSubmit={handleConfirmKillSwitch}
            className="w-full max-w-md border border-slate-700 bg-[#0F1623] rounded-lg p-5 space-y-4"
          >
            <h2 id="kill-switch-dialog-title" className="text-base font-semibold text-slate-100">
              {killSwitch?.active
                ? 'Resume Autonomous Operations'
                : 'Activate Backend Kill Switch'}
            </h2>
            <p className="text-xs text-slate-400 leading-relaxed">
              {killSwitch?.active
                ? 'Deactivating the Kill Switch re-enables autonomous pull request investigations and approved write execution.'
                : 'Activating the Kill Switch immediately aborts in-flight jobs, blocks incoming webhooks, stops external provider calls, and prevents privileged executions.'}
            </p>
            <div>
              <label className="block text-xs text-slate-300 mb-1.5">
                Operational Reason (recorded in audit trail)
              </label>
              <input
                type="text"
                required
                value={killSwitchReason}
                onChange={(e) => setKillSwitchReason(e.target.value)}
                placeholder={
                  killSwitch?.active
                    ? 'Incident resolved; resuming normal operation'
                    : 'Suspicious webhook flood or incident containment'
                }
                className="w-full px-3 py-2 rounded-md bg-[#090D16] border border-slate-700 text-xs text-slate-100 focus:outline-none focus:border-cyan-400"
              />
            </div>
            <div className="flex items-center justify-end gap-2 pt-2 border-t border-slate-800">
              <button
                type="button"
                onClick={() => setKillSwitchDialogOpen(false)}
                className="px-3.5 py-2 rounded-md border border-slate-700 text-xs text-slate-300 hover:text-slate-100"
              >
                Cancel
              </button>
              <button
                type="submit"
                className={`px-4 py-2 rounded-md text-xs font-semibold ${
                  killSwitch?.active
                    ? 'bg-emerald-500 text-slate-950 hover:bg-emerald-400'
                    : 'bg-rose-500 text-white hover:bg-rose-400'
                }`}
              >
                {killSwitch?.active ? 'Resume Operations' : 'Activate Kill Switch'}
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
