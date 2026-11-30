import { useEffect, useState } from 'react';
import {
  ArrowRight,
  CheckCircle2,
  GitPullRequest,
  Lock,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { api, setAuthToken, type PublicSummaryResponse } from '../api/client';
import type { UserProfile } from '../types/security';

interface LandingPageProps {
  onAuthenticated: (user: UserProfile) => void;
}

const WORKFLOW_STEPS = [
  {
    index: '01.',
    title: 'Authenticate & Deduplicate PR Event',
    detail:
      'Validates HMAC-SHA256 webhook signatures, blocks replay deliveries, and creates a traceable review job.',
  },
  {
    index: '02.',
    title: 'Map Code Relationships & Blast Radius',
    detail:
      'Queries Graphify MCP (or local static fallback when unavailable) to trace touched entrypoints, services, and sinks.',
  },
  {
    index: '03.',
    title: 'Run Deterministic Scanners & Advisory Checks',
    detail:
      'Executes SAST, secret redaction, prompt-injection defense, workflow permissions, IaC, and OSV.dev / Keenable checks.',
  },
  {
    index: '04.',
    title: 'Correlate Evidence & Enforce Governance',
    detail:
      'Synthesizes verified evidence with Gemini structured reasoning, emits ALLOW / REVIEW / BLOCK, and gates GitHub writes behind human approval.',
  },
];

export function LandingPage({ onAuthenticated }: LandingPageProps) {
  const [summary, setSummary] = useState<PublicSummaryResponse | null>(null);
  const [bootstrap, setBootstrap] = useState<{
    hasAdmin: boolean;
    userCount: number;
    organisationName: string;
  } | null>(null);
  const [authMode, setAuthMode] = useState<'register' | 'login'>('register');
  const [email, setEmail] = useState('');
  const [name, setName] = useState('');
  const [organisationName, setOrganisationName] = useState('AGENTGUARD Security Engineering');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    api.publicSummary().then(setSummary).catch(() => {});
    api
      .bootstrapStatus()
      .then((b) => {
        setBootstrap(b);
        setAuthMode(b.hasAdmin ? 'login' : 'register');
        setOrganisationName(b.organisationName);
      })
      .catch(() => {});
  }, []);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const res =
        authMode === 'register'
          ? await api.register({ email, name, password, organisationName })
          : await api.login({ email, password });
      setAuthToken(res.token);
      onAuthenticated(res.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="min-h-screen bg-[#090D16] text-slate-100">
      <header className="border-b border-slate-800/90 bg-[#0D1320]/95 sticky top-0 z-20">
        <div className="max-w-7xl mx-auto px-6 h-16 flex items-center justify-between gap-8">
          <a
            href="#top"
            className="flex items-center gap-2.5 font-display font-bold text-base tracking-tight text-slate-100 whitespace-nowrap shrink-0"
          >
            <ShieldCheck className="w-5 h-5 text-cyan-400" />
            AGENTGUARD
          </a>

          <nav className="hidden md:flex items-center gap-7 text-sm font-medium text-slate-400">
            <a href="#workflow" className="hover:text-slate-100 transition-colors whitespace-nowrap shrink-0">
              Workflow
            </a>
            <a href="#example" className="hover:text-slate-100 transition-colors whitespace-nowrap shrink-0">
              Investigation
            </a>
            <a href="#integrations" className="hover:text-slate-100 transition-colors whitespace-nowrap shrink-0">
              Integrations
            </a>
            <a href="#principles" className="hover:text-slate-100 transition-colors whitespace-nowrap shrink-0">
              Governance
            </a>
          </nav>

          <div className="shrink-0">
            <a
              href="#access"
              className="px-4 py-2 rounded-md text-xs font-semibold bg-cyan-400 text-slate-950 hover:bg-cyan-300 transition-colors whitespace-nowrap shrink-0"
            >
              Open Console
            </a>
          </div>
        </div>
      </header>

      <main id="top" className="max-w-7xl mx-auto px-6 py-16 space-y-24">
        <section className="grid lg:grid-cols-12 gap-12 items-start">
          <div className="lg:col-span-7 space-y-6 pt-2">
            <p className="text-xs font-mono text-cyan-400">
              Autonomous Security Intelligence · Developer Workflow Track
            </p>
            <h1 className="text-4xl sm:text-5xl font-bold tracking-tight text-slate-50 leading-[1.12] max-w-2xl">
              Understand. Investigate. Verify. Protect.
            </h1>
            <p className="text-base text-slate-300 leading-relaxed max-w-2xl">
              AGENTGUARD operates as a coordinated 15-agent security engineering team for GitHub
              pull requests. It investigates diffs, maps code relationships, runs deterministic
              scanners, isolates prompt injections, correlates evidence with Gemini, and enforces
              human-approved remediation under a backend Kill Switch.
            </p>

            <div className="flex flex-wrap items-center gap-4 pt-2">
              <a
                href="#access"
                className="inline-flex items-center gap-2 px-5 py-2.5 rounded-md text-sm font-semibold bg-cyan-400 text-slate-950 hover:bg-cyan-300 transition-colors whitespace-nowrap"
              >
                Launch Command Centre
                <ArrowRight className="w-4 h-4" />
              </a>
              <a
                href="#workflow"
                className="inline-flex items-center gap-2 px-5 py-2.5 rounded-md text-sm font-medium border border-slate-700 text-slate-200 hover:border-slate-500 transition-colors whitespace-nowrap"
              >
                Inspect Architecture
              </a>
            </div>

            <div className="grid grid-cols-3 gap-6 pt-8 border-t border-slate-800/90 max-w-xl">
              <div>
                <p className="font-mono tabular-nums text-2xl font-semibold text-slate-50">
                  {summary?.specialistAgentCount ?? 15}
                </p>
                <p className="text-xs text-slate-400 mt-1">Specialist security agents</p>
              </div>
              <div>
                <p className="font-mono tabular-nums text-2xl font-semibold text-slate-50">
                  {summary?.repositoriesCount ?? 4}
                </p>
                <p className="text-xs text-slate-400 mt-1">Indexed repositories</p>
              </div>
              <div>
                <p className="font-mono tabular-nums text-2xl font-semibold text-emerald-400">
                  Zero
                </p>
                <p className="text-xs text-slate-400 mt-1">Unapproved repo writes</p>
              </div>
            </div>
          </div>

          <div
            id="access"
            className="lg:col-span-5 border border-slate-800 bg-[#0F1623] rounded-lg p-6 space-y-5"
          >
            <div className="flex items-center justify-between gap-4 border-b border-slate-800 pb-4">
              <div>
                <h2 className="text-base font-semibold text-slate-100">
                  {bootstrap && !bootstrap.hasAdmin
                    ? 'Initialize Security Workspace'
                    : authMode === 'login'
                      ? 'Sign In to Command Centre'
                      : 'Create Engineer Account'}
                </h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  {bootstrap && !bootstrap.hasAdmin
                    ? 'First registered account becomes Organisation Admin.'
                    : 'Server-verified scrypt authentication & in-memory Bearer session.'}
                </p>
              </div>
              <Lock className="w-4 h-4 text-cyan-400 shrink-0" />
            </div>

            <div className="flex items-center gap-1 p-1 bg-[#090D16] border border-slate-800 rounded-md">
              <button
                type="button"
                onClick={() => {
                  setAuthMode('register');
                  setError(null);
                }}
                className={`flex-1 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap ${
                  authMode === 'register'
                    ? 'bg-slate-800 text-slate-100'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {bootstrap && !bootstrap.hasAdmin ? 'Admin Setup' : 'Sign Up'}
              </button>
              <button
                type="button"
                onClick={() => {
                  setAuthMode('login');
                  setError(null);
                }}
                className={`flex-1 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap ${
                  authMode === 'login'
                    ? 'bg-slate-800 text-slate-100'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Sign In
              </button>
            </div>

            <form onSubmit={handleSubmit} className="space-y-4">
              {authMode === 'register' && (
                <>
                  <div>
                    <label className="block text-xs font-medium text-slate-300 mb-1.5">
                      Full Name
                    </label>
                    <input
                      type="text"
                      required
                      value={name}
                      onChange={(e) => setName(e.target.value)}
                      placeholder="Alex Rivera"
                      className="w-full px-3 py-2 rounded-md bg-[#090D16] border border-slate-700 text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-400"
                    />
                  </div>
                  {bootstrap && !bootstrap.hasAdmin && (
                    <div>
                      <label className="block text-xs font-medium text-slate-300 mb-1.5">
                        Organisation Name
                      </label>
                      <input
                        type="text"
                        required
                        value={organisationName}
                        onChange={(e) => setOrganisationName(e.target.value)}
                        className="w-full px-3 py-2 rounded-md bg-[#090D16] border border-slate-700 text-sm text-slate-100 focus:outline-none focus:border-cyan-400"
                      />
                    </div>
                  )}
                </>
              )}

              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Work Email
                </label>
                <input
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="security@company.com"
                  className="w-full px-3 py-2 rounded-md bg-[#090D16] border border-slate-700 text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-400"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Password (min 8 characters)
                </label>
                <input
                  type="password"
                  required
                  minLength={8}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="••••••••••••"
                  className="w-full px-3 py-2 rounded-md bg-[#090D16] border border-slate-700 text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-400"
                />
              </div>

              {error && (
                <p className="text-xs text-rose-400 bg-rose-500/10 border border-rose-500/30 rounded-md px-3 py-2">
                  {error}
                </p>
              )}

              <button
                type="submit"
                disabled={submitting}
                className="w-full py-2.5 rounded-md text-sm font-semibold bg-cyan-400 text-slate-950 hover:bg-cyan-300 disabled:opacity-50 transition-colors"
              >
                {submitting
                  ? 'Authenticating…'
                  : authMode === 'register'
                    ? bootstrap && !bootstrap.hasAdmin
                      ? 'Create Admin Account & Enter'
                      : 'Create Account'
                    : 'Sign In'}
              </button>
            </form>
          </div>
        </section>

        <section id="workflow" className="space-y-8 border-t border-slate-800/90 pt-16">
          <div className="max-w-2xl">
            <h2 className="text-2xl font-bold text-slate-50">
              End-to-End Autonomous Pull Request Pipeline
            </h2>
            <p className="text-sm text-slate-400 mt-2 leading-relaxed">
              Every GitHub pull request or manual diff triggers a bounded, auditable multi-agent
              investigation with strict separation between untrusted repository content and
              privileged execution controls.
            </p>
          </div>

          <div className="grid md:grid-cols-2 lg:grid-cols-4 gap-6">
            {WORKFLOW_STEPS.map((step) => (
              <div
                key={step.index}
                className="border border-slate-800 bg-[#0F1623] rounded-lg p-5 space-y-2.5"
              >
                <p className="font-mono text-xs text-cyan-400">{step.index}</p>
                <h3 className="text-sm font-semibold text-slate-100">{step.title}</h3>
                <p className="text-xs text-slate-400 leading-relaxed">{step.detail}</p>
              </div>
            ))}
          </div>
        </section>

        {summary?.exampleInvestigation && (
          <section id="example" className="space-y-6 border-t border-slate-800/90 pt-16">
            <div className="flex flex-wrap items-end justify-between gap-4">
              <div>
                <h2 className="text-2xl font-bold text-slate-50">
                  Live Workspace Investigation Preview
                </h2>
                <p className="text-sm text-slate-400 mt-1">
                  Loaded directly from the SQLite backend
                  {summary.exampleInvestigation.isDemo ? ' (Demo seed investigation)' : ''}.
                </p>
              </div>
              <span className="text-xs font-mono text-slate-400">
                {summary.exampleInvestigation.repositoryName} · PR #
                {summary.exampleInvestigation.prNumber}
              </span>
            </div>

            <div className="border border-slate-800 bg-[#0F1623] rounded-lg p-6 grid lg:grid-cols-12 gap-6 items-center">
              <div className="lg:col-span-8 space-y-2">
                <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
                  <GitPullRequest className="w-4 h-4 text-cyan-400" />
                  <span className="font-mono text-slate-300">
                    {summary.exampleInvestigation.repositoryName}
                  </span>
                  <span>·</span>
                  <span className="font-mono">PR #{summary.exampleInvestigation.prNumber}</span>
                  <span>·</span>
                  <span
                    className={`font-semibold ${
                      summary.exampleInvestigation.decision === 'BLOCK'
                        ? 'text-rose-400'
                        : summary.exampleInvestigation.decision === 'REVIEW'
                          ? 'text-amber-400'
                          : 'text-emerald-400'
                    }`}
                  >
                    Decision: {summary.exampleInvestigation.decision}
                  </span>
                </div>
                <h3 className="text-lg font-semibold text-slate-100">
                  {summary.exampleInvestigation.prTitle}
                </h3>
                {summary.exampleInvestigation.primaryFinding && (
                  <p className="text-xs text-slate-400 font-mono">
                    Primary finding: {summary.exampleInvestigation.primaryFinding.title} ·{' '}
                    {summary.exampleInvestigation.primaryFinding.cwe} ·{' '}
                    {summary.exampleInvestigation.primaryFinding.filePath}:
                    {summary.exampleInvestigation.primaryFinding.startLine}
                  </p>
                )}
              </div>
              <div className="lg:col-span-4 flex lg:justify-end">
                <a
                  href="#access"
                  className="inline-flex items-center gap-2 px-4 py-2 rounded-md text-xs font-medium border border-slate-700 text-slate-100 hover:border-cyan-400 transition-colors whitespace-nowrap"
                >
                  Inspect Full Trace &amp; Remediation
                  <ArrowRight className="w-3.5 h-3.5" />
                </a>
              </div>
            </div>
          </section>
        )}

        <section
          id="integrations"
          className="grid lg:grid-cols-12 gap-10 border-t border-slate-800/90 pt-16"
        >
          <div className="lg:col-span-6 space-y-4">
            <h2 className="text-2xl font-bold text-slate-50">
              Verified Provider &amp; Scanner Architecture
            </h2>
            <p className="text-sm text-slate-400 leading-relaxed">
              AGENTGUARD never fabricates provider connections or advisories. Every integration
              exposes its actual runtime status and falls back transparently to deterministic local
              verification when optional keys are absent.
            </p>
            <div className="divide-y divide-slate-800/90 border border-slate-800 bg-[#0F1623] rounded-lg">
              {(summary?.integrations ?? []).map((item) => (
                <div
                  key={item.provider}
                  className="px-4 py-3 flex items-center justify-between gap-4 text-xs"
                >
                  <span className="font-medium text-slate-200">{item.displayName}</span>
                  <span
                    className={`font-mono ${
                      item.status === 'connected'
                        ? 'text-emerald-400'
                        : item.status === 'degraded'
                          ? 'text-amber-400'
                          : 'text-slate-400'
                    }`}
                  >
                    {item.status}
                  </span>
                </div>
              ))}
            </div>
          </div>

          <div id="principles" className="lg:col-span-6 space-y-4">
            <h2 className="text-2xl font-bold text-slate-50">
              Non-Negotiable Autonomous Governance
            </h2>
            <p className="text-sm text-slate-400 leading-relaxed">
              Security controls are enforced in backend server code and persisted to SQLite, not
              solely in UI state.
            </p>
            <div className="space-y-3 border border-slate-800 bg-[#0F1623] rounded-lg p-5 text-xs text-slate-300">
              <div className="flex items-start gap-2.5">
                <CheckCircle2 className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
                <span>
                  <strong className="text-slate-100">Backend Kill Switch:</strong> Immediately aborts
                  in-flight jobs, blocks autonomous webhook runs, and halts GitHub writes.
                </span>
              </div>
              <div className="flex items-start gap-2.5">
                <CheckCircle2 className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
                <span>
                  <strong className="text-slate-100">SHA-256 Parameter-Bound Approvals:</strong>{' '}
                  Privileged write operations require explicit human sign-off bound to the exact
                  parameter hash; any modification invalidates approval.
                </span>
              </div>
              <div className="flex items-start gap-2.5">
                <ShieldAlert className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
                <span>
                  <strong className="text-slate-100">Prompt Injection Isolation:</strong> Untrusted
                  PR metadata, comments, and diffs are scanned deterministically and isolated from
                  system policies. Automatic PR merging is permanently forbidden.
                </span>
              </div>
            </div>
          </div>
        </section>
      </main>

      <footer className="border-t border-slate-800/90 mt-16">
        <div className="max-w-7xl mx-auto px-6 py-8 flex flex-wrap items-center justify-between gap-4 text-xs text-slate-500">
          <span>AGENTGUARD · Autonomous Security Intelligence Platform</span>
          <span>MIT License · Understand. Investigate. Verify. Protect.</span>
        </div>
      </footer>
    </div>
  );
}
