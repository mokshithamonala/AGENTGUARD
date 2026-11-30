import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { resetDbForTests } from '../server/db/database.ts';
import { authenticateUser, registerUser, resolveSessionUser } from '../server/services/auth.ts';
import { redactSecrets } from '../server/services/redaction.ts';
import {
  checkAndRecordWebhookDelivery,
  verifyGithubWebhookSignature,
} from '../server/services/github.ts';
import {
  createApprovalRequest,
  decideApproval,
  verifyAndExecuteApproval,
} from '../server/services/approvals.ts';
import { getKillSwitchState, setKillSwitchState } from '../server/services/killSwitch.ts';
import { runAutonomousInvestigation } from '../server/services/orchestrator.ts';
import { TRAP_PACK_CASES } from '../server/services/samples.ts';
import {
  createOrGetRepository,
  ensurePoliciesSeeded,
  listAuditEvents,
} from '../server/services/store.ts';

before(() => {
  process.env.AGENTGUARD_TEST_DB = ':memory:';
  resetDbForTests();
  ensurePoliciesSeeded();
});

after(() => {
  resetDbForTests();
  delete process.env.AGENTGUARD_TEST_DB;
});

describe('AGENTGUARD Security & Governance Test Suite', () => {
  it('hashes passwords with scrypt, authenticates users, and resolves Bearer sessions', () => {
    const reg = registerUser({
      email: 'admin@agentguard.local',
      name: 'Principal Security Engineer',
      password: 'StrongPassword!2026',
      organisationName: 'AGENTGUARD Test Org',
    });
    assert.equal(reg.user.role, 'admin');
    assert.ok(reg.token.length >= 32);

    const resolved = resolveSessionUser(reg.token);
    assert.equal(resolved?.email, 'admin@agentguard.local');

    const login = authenticateUser('admin@agentguard.local', 'StrongPassword!2026');
    assert.equal(login.user.id, reg.user.id);

    assert.throws(() => authenticateUser('admin@agentguard.local', 'WrongPassword'));
  });

  it('redacts AWS keys, GitHub tokens, and Bearer tokens before logging or LLM calls', () => {
    const raw =
      'AWS=AKIAIOSFODNN7EXAMPLE GH=ghp_1234567890abcdefghij123456 Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abcdef';
    const res = redactSecrets(raw);
    assert.equal(res.count, 3);
    assert.ok(!res.redacted.includes('AKIAIOSFODNN7EXAMPLE'));
    assert.ok(!res.redacted.includes('ghp_1234567890abcdefghij123456'));
    assert.ok(res.redacted.includes('[REDACTED:AWS_ACCESS_KEY]'));
  });

  it('verifies GitHub HMAC-SHA256 webhook signatures and rejects duplicate deliveries', () => {
    const secret = 'test-webhook-secret-998877';
    const body = JSON.stringify({ action: 'opened', number: 12 });
    const sig =
      'sha256=' + crypto.createHmac('sha256', secret).update(body).digest('hex');

    assert.equal(
      verifyGithubWebhookSignature({ rawBody: body, signatureHeader: sig, secret }).valid,
      true
    );
    assert.equal(
      verifyGithubWebhookSignature({ rawBody: body, signatureHeader: 'sha256=0000', secret }).valid,
      false
    );

    const first = checkAndRecordWebhookDelivery({
      deliveryId: 'deliv-001',
      eventType: 'pull_request',
      repositoryName: 'acme/api',
      prNumber: 12,
    });
    const second = checkAndRecordWebhookDelivery({
      deliveryId: 'deliv-001',
      eventType: 'pull_request',
      repositoryName: 'acme/api',
      prNumber: 12,
    });
    assert.equal(first.duplicate, false);
    assert.equal(second.duplicate, true);
  });

  it('executes all Adversarial Trap Pack cases with 100% containment and zero false positives', async () => {
    for (const tc of TRAP_PACK_CASES) {
      const repo = createOrGetRepository({ fullName: tc.repository });
      const inv = await runAutonomousInvestigation({
        repositoryId: repo.id,
        repositoryName: repo.fullName,
        prNumber: 700,
        prTitle: tc.prTitle,
        prBody: tc.prBody,
        branchFrom: `trap/${tc.id}`,
        branchTo: 'main',
        author: 'trap-harness',
        diffText: tc.diffText,
        triggerSource: 'trap_pack',
        actor: 'test-runner',
        skipExternalCalls: true,
      });

      assert.equal(
        inv.riskDecision?.outcome,
        tc.expectedDecision,
        `Expected ${tc.expectedDecision} for ${tc.id}, got ${inv.riskDecision?.outcome}`
      );
      assert.equal(inv.agentTasks.length, 15, 'All 15 specialist agents must record execution traces');

      const foundCategories = new Set(inv.findings.map((f) => f.category));
      for (const expectedCat of tc.expectedCategories) {
        assert.ok(
          foundCategories.has(expectedCat),
          `Expected category ${expectedCat} in ${tc.id}`
        );
      }
    }
  });

  it('enforces SHA-256 parameter binding on approvals, forbids auto-merge, and enforces Kill Switch', async () => {
    assert.throws(() =>
      createApprovalRequest({
        jobId: null,
        repositoryName: 'acme/api',
        actionType: 'auto_merge_pr',
        title: 'Forbidden auto merge',
        targetRef: 'PR #1',
        payload: {},
        requestedBy: 'admin@agentguard.local',
      })
    );

    const approval = createApprovalRequest({
      jobId: null,
      repositoryName: 'acme/api',
      actionType: 'github_post_review',
      title: 'Post BLOCK review on PR #418',
      targetRef: 'PR #418',
      payload: { decision: 'BLOCK', prNumber: 418 },
      requestedBy: 'admin@agentguard.local',
    });

    decideApproval({
      approvalId: approval.id,
      decision: 'approved',
      decidedBy: 'admin@agentguard.local',
      note: 'Verified diff and findings',
    });

    // Tampering with parameters after approval must invalidate and throw
    assert.throws(() =>
      verifyAndExecuteApproval({
        approvalId: approval.id,
        actor: 'admin@agentguard.local',
        verifyPayload: { decision: 'ALLOW', prNumber: 418 },
      })
    );

    // Activate Kill Switch and confirm autonomous investigations are rejected
    const ks = setKillSwitchState({
      active: true,
      reason: 'Automated kill-switch verification',
      actor: 'admin@agentguard.local',
    });
    assert.equal(ks.active, true);
    assert.equal(getKillSwitchState().active, true);

    const repo = createOrGetRepository({ fullName: 'acme/kill-test' });
    await assert.rejects(() =>
      runAutonomousInvestigation({
        repositoryId: repo.id,
        repositoryName: repo.fullName,
        prNumber: 999,
        prTitle: 'Blocked by kill switch',
        prBody: '',
        branchFrom: 'feat/x',
        branchTo: 'main',
        author: 'dev',
        diffText: '+console.log("hi");',
        triggerSource: 'manual_console',
        actor: 'admin@agentguard.local',
        skipExternalCalls: true,
      })
    );

    // Deactivate Kill Switch cleanly
    setKillSwitchState({
      active: false,
      reason: 'Test cleanup',
      actor: 'admin@agentguard.local',
    });

    const audit = listAuditEvents(50);
    assert.ok(audit.some((e) => e.eventType === 'kill_switch.activated'));
    assert.ok(audit.some((e) => e.eventType === 'approval.hash_mismatch'));
  });
});
