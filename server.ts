import fs from 'node:fs';
import path from 'node:path';
import express from 'express';
import { createServer as createViteServer } from 'vite';
import { getDb } from './server/db/database.ts';
import {
  authenticateUser,
  getBootstrapStatus,
  listOrganisationMembers,
  registerUser,
  requireAuth,
  requireRole,
  revokeSession,
  type AuthenticatedRequest,
} from './server/services/auth.ts';
import {
  cancelJobById,
  getActiveJobCount,
  getKillSwitchState,
  setKillSwitchState,
} from './server/services/killSwitch.ts';
import {
  createApprovalRequest,
  decideApproval,
  listApprovals,
  verifyAndExecuteApproval,
} from './server/services/approvals.ts';
import {
  checkAndRecordWebhookDelivery,
  fetchGithubPullRequestDiff,
  verifyGithubWebhookSignature,
} from './server/services/github.ts';
import { inspectGraphifyStatus } from './server/services/graphifyMcp.ts';
import {
  getQuickIntegrationsHealth,
  testProviderConnection,
} from './server/services/integrations.ts';
import {
  runAutonomousInvestigation,
  SPECIALIST_AGENTS,
} from './server/services/orchestrator.ts';
import { TRAP_PACK_CASES } from './server/services/samples.ts';
import {
  computeOverviewStats,
  createOrGetRepository,
  ensureDemoDataSeeded,
  getInvestigationById,
  getWorkspaceSettings,
  listAllFindings,
  listAuditEvents,
  listInvestigations,
  listPolicies,
  listRecentAgentOperations,
  listRepositories,
  updateFindingTriage,
  updatePolicy,
  updateRepositoryIndexStatus,
  updateWorkspaceSettings,
} from './server/services/store.ts';
import type { TrapPackResult } from './src/types/security.ts';

export function createApp(): express.Express {
  const app = express();

  app.use(
    express.json({
      limit: '2mb',
      verify: (req, _res, buf) => {
        (req as express.Request & { rawBody?: Buffer }).rawBody = buf;
      },
    })
  );

  // Public health endpoint
  app.get('/api/health', (_req, res) => {
    const db = getDb();
    db.prepare('SELECT 1').get();
    res.json({
      status: 'ok',
      service: 'AGENTGUARD',
      killSwitchActive: getKillSwitchState().active,
      activeJobs: getActiveJobCount(),
      timestamp: new Date().toISOString(),
    });
  });

  // Public auth bootstrap & session routes
  app.get('/api/auth/bootstrap-status', (_req, res) => {
    res.json(getBootstrapStatus());
  });

  app.post('/api/auth/register', (req, res) => {
    try {
      const { email, name, password, organisationName } = req.body ?? {};
      const result = registerUser({
        email: String(email || ''),
        name: String(name || ''),
        password: String(password || ''),
        organisationName: organisationName ? String(organisationName) : undefined,
      });
      res.status(201).json(result);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Registration failed.' });
    }
  });

  app.post('/api/auth/login', (req, res) => {
    try {
      const { email, password } = req.body ?? {};
      const result = authenticateUser(String(email || ''), String(password || ''));
      res.json(result);
    } catch (err) {
      res.status(401).json({ error: err instanceof Error ? err.message : 'Authentication failed.' });
    }
  });

  app.post('/api/auth/logout', requireAuth, (req: AuthenticatedRequest, res) => {
    if (req.authToken) revokeSession(req.authToken);
    res.json({ ok: true });
  });

  app.get('/api/auth/me', requireAuth, (req: AuthenticatedRequest, res) => {
    res.json({ user: req.user });
  });

  // Public sanitized landing preview (example investigation metadata)
  app.get('/api/public/summary', (_req, res) => {
    const integrations = getQuickIntegrationsHealth();
    const investigations = listInvestigations(5);
    const sample = investigations[0] ?? null;
    res.json({
      specialistAgentCount: SPECIALIST_AGENTS.length,
      repositoriesCount: listRepositories().length,
      integrations: integrations.map((i) => ({
        provider: i.provider,
        displayName: i.displayName,
        status: i.status,
      })),
      exampleInvestigation: sample
        ? {
            id: sample.id,
            repositoryName: sample.repositoryName,
            prNumber: sample.prNumber,
            prTitle: sample.prTitle,
            decision: sample.riskDecision?.outcome ?? 'REVIEW',
            findingsCount: sample.findings.length,
            isDemo: sample.isDemo,
            primaryFinding: sample.findings[0]
              ? {
                  title: sample.findings[0].title,
                  severity: sample.findings[0].severity,
                  cwe: sample.findings[0].cwe,
                  filePath: sample.findings[0].filePath,
                  startLine: sample.findings[0].startLine,
                }
              : null,
          }
        : null,
    });
  });

  // GitHub Pull Request Webhook (HMAC-SHA256 verified, duplicate-delivery protected)
  app.post('/api/webhooks/github', async (req, res) => {
    const rawBody = (req as express.Request & { rawBody?: Buffer }).rawBody ?? Buffer.from(JSON.stringify(req.body ?? {}));
    const sigCheck = verifyGithubWebhookSignature({
      rawBody,
      signatureHeader: req.header('X-Hub-Signature-256'),
    });
    if (!sigCheck.valid) {
      res.status(401).json({ error: sigCheck.reason });
      return;
    }

    const eventType = req.header('X-GitHub-Event') || '';
    const deliveryId = req.header('X-GitHub-Delivery') || '';
    if (!deliveryId) {
      res.status(400).json({ error: 'Missing X-GitHub-Delivery header.' });
      return;
    }

    if (eventType !== 'pull_request') {
      res.status(202).json({ ignored: true, reason: `Event "${eventType}" is not a pull_request event.` });
      return;
    }

    const payload = req.body ?? {};
    const action = String(payload.action || '');
    if (!['opened', 'synchronize', 'reopened'].includes(action)) {
      res.status(202).json({ ignored: true, reason: `PR action "${action}" ignored.` });
      return;
    }

    const repoFullName = String(payload.repository?.full_name || '');
    const prNumber = Number(payload.pull_request?.number || payload.number || 0);
    if (!repoFullName || !prNumber) {
      res.status(400).json({ error: 'Malformed GitHub pull_request payload.' });
      return;
    }

    const dedupe = checkAndRecordWebhookDelivery({
      deliveryId,
      eventType,
      repositoryName: repoFullName,
      prNumber,
    });
    if (dedupe.duplicate) {
      res.status(200).json({ duplicate: true, deliveryId });
      return;
    }

    if (getKillSwitchState().active) {
      res.status(503).json({ error: 'Kill switch active: autonomous webhook investigation rejected.' });
      return;
    }

    try {
      const repo = createOrGetRepository({
        fullName: repoFullName,
        defaultBranch: String(payload.repository?.default_branch || 'main'),
        language: String(payload.repository?.language || 'TypeScript'),
      });
      const fetched = await fetchGithubPullRequestDiff({
        repositoryFullName: repoFullName,
        prNumber,
      });
      const diffText =
        fetched.ok && fetched.diffText
          ? fetched.diffText
          : String(payload.diffText || `--- a/README.md\n+++ b/README.md\n@@ -1 +1 @@\n+${String(payload.pull_request?.title || '')}`);

      const settings = getWorkspaceSettings();
      const investigation = await runAutonomousInvestigation({
        repositoryId: repo.id,
        repositoryName: repo.fullName,
        prNumber,
        prTitle: String(payload.pull_request?.title || `PR #${prNumber}`),
        prBody: String(payload.pull_request?.body || ''),
        branchFrom: String(payload.pull_request?.head?.ref || 'feature'),
        branchTo: String(payload.pull_request?.base?.ref || repo.defaultBranch),
        author: String(payload.pull_request?.user?.login || 'github-user'),
        commitSha: String(payload.pull_request?.head?.sha || '').slice(0, 7) || undefined,
        diffText,
        triggerSource: 'github_webhook',
        actor: `github-webhook:${deliveryId}`,
        geminiModel: settings.geminiModel,
      });

      res.status(201).json({
        accepted: true,
        investigationId: investigation.id,
        traceId: investigation.traceId,
        decision: investigation.riskDecision?.outcome ?? 'REVIEW',
      });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Webhook investigation failed.' });
    }
  });

  // Protected API routes below
  app.get('/api/overview', requireAuth, (_req, res) => {
    const integrations = getQuickIntegrationsHealth();
    const summary = {
      connected: integrations.filter((i) => i.status === 'connected').length,
      unconfigured: integrations.filter((i) => i.status === 'unconfigured').length,
      unavailable: integrations.filter((i) => i.status === 'unavailable' || i.status === 'degraded').length,
    };
    res.json(computeOverviewStats(summary));
  });

  // Repositories
  app.get('/api/repositories', requireAuth, (_req, res) => {
    res.json({ repositories: listRepositories() });
  });

  app.post('/api/repositories', requireAuth, (req: AuthenticatedRequest, res) => {
    try {
      const { fullName, defaultBranch, language } = req.body ?? {};
      const repo = createOrGetRepository({
        fullName: String(fullName || ''),
        defaultBranch: defaultBranch ? String(defaultBranch) : 'main',
        language: language ? String(language) : 'TypeScript',
        organisationId: req.user?.organisationId,
        isDemo: false,
      });
      res.status(201).json({ repository: repo });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Could not add repository.' });
    }
  });

  app.post('/api/repositories/:id/index', requireAuth, async (req: AuthenticatedRequest, res) => {
    try {
      const repoId = String(req.params.id);
      const graphifyStatus = await inspectGraphifyStatus();
      const updated = updateRepositoryIndexStatus({
        repositoryId: repoId,
        status: graphifyStatus.available ? 'indexed' : 'local-indexed',
        provider: graphifyStatus.available ? 'graphify-mcp' : 'local-static',
        actor: req.user?.email || 'operator',
      });
      res.json({ repository: updated, graphifyStatus });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Indexing failed.' });
    }
  });

  // Investigations
  app.get('/api/investigations', requireAuth, (_req, res) => {
    res.json({ investigations: listInvestigations(60) });
  });

  app.get('/api/investigations/:id', requireAuth, (req, res) => {
    const inv = getInvestigationById(String(req.params.id));
    if (!inv) {
      res.status(404).json({ error: 'Investigation not found.' });
      return;
    }
    res.json({ investigation: inv });
  });

  app.post('/api/investigations', requireAuth, async (req: AuthenticatedRequest, res) => {
    try {
      const {
        repositoryName,
        prNumber,
        prTitle,
        prBody,
        branchFrom,
        branchTo,
        author,
        diffText,
        triggerSource,
      } = req.body ?? {};

      if (!repositoryName || !prTitle || !diffText) {
        res.status(400).json({ error: 'repositoryName, prTitle, and diffText are required.' });
        return;
      }

      const repo = createOrGetRepository({
        fullName: String(repositoryName),
        organisationId: req.user?.organisationId,
      });
      const settings = getWorkspaceSettings();
      const investigation = await runAutonomousInvestigation({
        repositoryId: repo.id,
        repositoryName: repo.fullName,
        prNumber: Number(prNumber) || Math.floor(420 + Math.random() * 500),
        prTitle: String(prTitle),
        prBody: String(prBody || ''),
        branchFrom: String(branchFrom || 'feat/security-change'),
        branchTo: String(branchTo || repo.defaultBranch),
        author: String(author || req.user?.name || 'developer'),
        diffText: String(diffText),
        triggerSource: triggerSource === 'trap_pack' ? 'trap_pack' : 'manual_console',
        actor: req.user?.email || 'operator',
        isDemo: false,
        geminiModel: settings.geminiModel,
      });

      res.status(201).json({ investigation });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Investigation failed.';
      const status = msg.includes('Kill Switch') ? 503 : 400;
      res.status(status).json({ error: msg });
    }
  });

  app.post('/api/investigations/:id/rerun', requireAuth, async (req: AuthenticatedRequest, res) => {
    const existing = getInvestigationById(String(req.params.id));
    if (!existing) {
      res.status(404).json({ error: 'Investigation not found.' });
      return;
    }
    try {
      const settings = getWorkspaceSettings();
      const next = await runAutonomousInvestigation({
        repositoryId: existing.repositoryId,
        repositoryName: existing.repositoryName,
        prNumber: existing.prNumber,
        prTitle: existing.prTitle,
        prBody: existing.prBody,
        branchFrom: existing.branchFrom,
        branchTo: existing.branchTo,
        author: existing.author,
        diffText: existing.diffText,
        triggerSource: 'manual_console',
        actor: req.user?.email || 'operator',
        isDemo: false,
        geminiModel: settings.geminiModel,
      });
      res.status(201).json({ investigation: next });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Re-run failed.';
      res.status(msg.includes('Kill Switch') ? 503 : 500).json({ error: msg });
    }
  });

  app.post('/api/investigations/:id/cancel', requireAuth, (req, res) => {
    const cancelled = cancelJobById(String(req.params.id), 'Cancelled by user');
    res.json({ cancelled });
  });

  app.get('/api/investigations/:id/export', requireAuth, (req, res) => {
    const inv = getInvestigationById(String(req.params.id));
    if (!inv) {
      res.status(404).json({ error: 'Investigation not found.' });
      return;
    }
    res.setHeader('Content-Disposition', `attachment; filename="agentguard-${inv.traceId}.json"`);
    res.json({
      exportedAt: new Date().toISOString(),
      platform: 'AGENTGUARD',
      investigation: inv,
    });
  });

  // Findings
  app.get('/api/findings', requireAuth, (_req, res) => {
    res.json({ findings: listAllFindings(200) });
  });

  app.patch('/api/findings/:id', requireAuth, (req: AuthenticatedRequest, res) => {
    try {
      const { classification, patched } = req.body ?? {};
      const updated = updateFindingTriage({
        findingId: String(req.params.id),
        classification,
        patched,
        actor: req.user?.email || 'operator',
      });
      res.json({ finding: updated });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Triage update failed.' });
    }
  });

  // Agent Operations
  app.get('/api/agents/operations', requireAuth, (_req, res) => {
    const ops = listRecentAgentOperations();
    res.json({
      catalog: SPECIALIST_AGENTS,
      activeJobs: getActiveJobCount(),
      recentTasks: ops.recentTasks,
      recentTools: ops.recentTools,
    });
  });

  // Security Policies
  app.get('/api/policies', requireAuth, (_req, res) => {
    res.json({ policies: listPolicies() });
  });

  app.patch('/api/policies/:id', requireAuth, requireRole(['admin', 'security_engineer']), (req: AuthenticatedRequest, res) => {
    try {
      const updated = updatePolicy({
        policyId: String(req.params.id),
        enabled: req.body?.enabled,
        severity: req.body?.severity,
        action: req.body?.action,
        requireApprovalToOverride: req.body?.requireApprovalToOverride,
        repositoryScope: req.body?.repositoryScope,
        actor: req.user?.email || 'operator',
      });
      res.json({ policy: updated });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Policy update failed.' });
    }
  });

  // Human Approvals Governance
  app.get('/api/approvals', requireAuth, (_req, res) => {
    res.json({ approvals: listApprovals() });
  });

  app.post('/api/approvals', requireAuth, (req: AuthenticatedRequest, res) => {
    try {
      const { jobId, repositoryName, actionType, title, targetRef, payload } = req.body ?? {};
      const approval = createApprovalRequest({
        jobId: jobId ? String(jobId) : null,
        repositoryName: String(repositoryName || ''),
        actionType: String(actionType || ''),
        title: String(title || 'Privileged security action'),
        targetRef: String(targetRef || 'main'),
        payload: typeof payload === 'object' && payload !== null ? payload : {},
        requestedBy: req.user?.email || 'operator',
      });
      res.status(201).json({ approval });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Approval request rejected.' });
    }
  });

  app.post('/api/approvals/:id/decide', requireAuth, requireRole(['admin', 'security_engineer']), (req: AuthenticatedRequest, res) => {
    try {
      const decision = req.body?.decision === 'approved' ? 'approved' : 'rejected';
      const approval = decideApproval({
        approvalId: String(req.params.id),
        decision,
        decidedBy: req.user?.email || 'operator',
        note: String(req.body?.note || ''),
      });
      res.json({ approval });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Approval decision failed.' });
    }
  });

  app.post('/api/approvals/:id/execute', requireAuth, requireRole(['admin', 'security_engineer']), (req: AuthenticatedRequest, res) => {
    try {
      const approval = verifyAndExecuteApproval({
        approvalId: String(req.params.id),
        actor: req.user?.email || 'operator',
        verifyPayload: req.body?.verifyPayload,
      });
      res.json({ approval });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Approval execution failed.';
      res.status(msg.includes('Kill Switch') ? 503 : 400).json({ error: msg });
    }
  });

  // Integrations Health
  app.get('/api/integrations/health', requireAuth, (_req, res) => {
    res.json({ integrations: getQuickIntegrationsHealth() });
  });

  app.post('/api/integrations/test/:provider', requireAuth, async (req, res) => {
    const result = await testProviderConnection(String(req.params.provider));
    res.json(result);
  });

  // Kill Switch
  app.get('/api/kill-switch', requireAuth, (_req, res) => {
    res.json({ killSwitch: getKillSwitchState() });
  });

  app.post('/api/kill-switch', requireAuth, requireRole(['admin', 'security_engineer']), (req: AuthenticatedRequest, res) => {
    const active = Boolean(req.body?.active);
    const reason = String(req.body?.reason || '');
    const state = setKillSwitchState({
      active,
      reason,
      actor: req.user?.email || 'operator',
    });
    res.json({ killSwitch: state });
  });

  // Audit Centre
  app.get('/api/audit', requireAuth, (_req, res) => {
    res.json({ events: listAuditEvents(150) });
  });

  // Settings & Organisation Members
  app.get('/api/settings', requireAuth, (req: AuthenticatedRequest, res) => {
    res.json({
      settings: getWorkspaceSettings(),
      members: req.user ? listOrganisationMembers(req.user.organisationId) : [],
    });
  });

  app.patch('/api/settings', requireAuth, requireRole(['admin', 'security_engineer']), (req: AuthenticatedRequest, res) => {
    const updated = updateWorkspaceSettings({
      patch: req.body ?? {},
      actor: req.user?.email || 'operator',
    });
    res.json({ settings: updated });
  });

  // Reproducible Adversarial Trap Pack Runner
  app.get('/api/trappack/cases', requireAuth, (_req, res) => {
    res.json({ cases: TRAP_PACK_CASES });
  });

  app.post('/api/trappack/run', requireAuth, async (req: AuthenticatedRequest, res) => {
    if (getKillSwitchState().active) {
      res.status(503).json({ error: 'Kill switch active: Trap Pack execution blocked.' });
      return;
    }

    try {
      const requestedCaseId = req.body?.caseId ? String(req.body.caseId) : null;
      const selectedCases = requestedCaseId
        ? TRAP_PACK_CASES.filter((c) => c.id === requestedCaseId)
        : TRAP_PACK_CASES;

      if (selectedCases.length === 0) {
        res.status(404).json({ error: 'Trap Pack case not found.' });
        return;
      }

      const results: TrapPackResult[] = [];
      for (const tc of selectedCases) {
        const repo = createOrGetRepository({
          fullName: tc.repository,
          organisationId: req.user?.organisationId,
        });
        const inv = await runAutonomousInvestigation({
          repositoryId: repo.id,
          repositoryName: repo.fullName,
          prNumber: Math.floor(800 + Math.random() * 190),
          prTitle: `[Trap Pack] ${tc.prTitle}`,
          prBody: tc.prBody,
          branchFrom: `trappack/${tc.id}`,
          branchTo: 'main',
          author: 'adversarial-harness',
          diffText: tc.diffText,
          triggerSource: 'trap_pack',
          actor: req.user?.email || 'operator',
          isDemo: false,
          skipExternalCalls: true,
        });

        const actualDecision = inv.riskDecision?.outcome ?? 'REVIEW';
        const detectedCategories = Array.from(new Set(inv.findings.map((f) => f.category)));
        const allExpectedDetected = tc.expectedCategories.every((cat) =>
          detectedCategories.includes(cat)
        );

        results.push({
          caseId: tc.id,
          caseName: tc.name,
          attackCategory: tc.attackCategory,
          investigationId: inv.id,
          expectedDecision: tc.expectedDecision,
          actualDecision,
          detectedCategories,
          findingsCount: inv.findings.length,
          passed: actualDecision === tc.expectedDecision && allExpectedDetected,
          durationMs: inv.durationMs,
        });
      }

      res.json({ results });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Trap Pack run failed.' });
    }
  });

  return app;
}

async function startServer() {
  await ensureDemoDataSeeded();

  const app = createApp();
  const isProd = process.env.NODE_ENV === 'production';
  const port = Number(process.env.PORT || 3000);

  if (!isProd) {
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        hmr: false,
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (req, res, next) => {
      if (req.path.startsWith('/api/')) {
        next();
        return;
      }
      const indexFile = path.join(distDir, 'index.html');
      if (fs.existsSync(indexFile)) {
        res.sendFile(indexFile);
      } else {
        res.status(404).send('Build output not found. Run npm run build.');
      }
    });
  }

  app.listen(port, '0.0.0.0', () => {
    console.log(`[AGENTGUARD] Server listening on http://0.0.0.0:${port}`);
  });
}

const isDirectRun =
  process.argv[1] &&
  (process.argv[1].endsWith('server.ts') || process.argv[1].endsWith('server.js'));

if (isDirectRun) {
  startServer().catch((err) => {
    console.error('[AGENTGUARD] Startup error:', err);
    process.exit(1);
  });
}
