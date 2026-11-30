import crypto from 'node:crypto';
import { getDb } from '../db/database.ts';
import type { ApprovalRecord, ApprovalStatus } from '../../src/types/security.ts';
import { getKillSwitchState } from './killSwitch.ts';

const ALLOWED_ACTION_TYPES = new Set<ApprovalRecord['actionType']>([
  'github_post_review',
  'create_remediation_branch',
  'policy_override',
  'permission_change',
]);

export function computeActionHash(params: {
  actionType: string;
  repositoryName: string;
  targetRef: string;
  payload: Record<string, unknown>;
}): string {
  const canonical = JSON.stringify({
    actionType: params.actionType,
    repositoryName: params.repositoryName,
    targetRef: params.targetRef,
    payload: params.payload,
  });
  return crypto.createHash('sha256').update(canonical).digest('hex');
}

function mapRow(row: Record<string, unknown>): ApprovalRecord {
  return {
    id: String(row.id),
    jobId: row.job_id ? String(row.job_id) : null,
    repositoryName: String(row.repository_name),
    actionType: row.action_type as ApprovalRecord['actionType'],
    title: String(row.title),
    targetRef: String(row.target_ref),
    payloadJson: String(row.payload_json),
    actionHash: String(row.action_hash),
    status: row.status as ApprovalStatus,
    requestedBy: String(row.requested_by),
    decidedBy: row.decided_by ? String(row.decided_by) : null,
    decisionNote: row.decision_note ? String(row.decision_note) : null,
    executedAt: row.executed_at ? String(row.executed_at) : null,
    executionResult: row.execution_result ? String(row.execution_result) : null,
    createdAt: String(row.created_at),
  };
}

export function listApprovals(): ApprovalRecord[] {
  const db = getDb();
  const rows = db
    .prepare('SELECT * FROM approvals ORDER BY created_at DESC LIMIT 100')
    .all() as Array<Record<string, unknown>>;
  return rows.map(mapRow);
}

export function createApprovalRequest(params: {
  jobId: string | null;
  repositoryName: string;
  actionType: string;
  title: string;
  targetRef: string;
  payload: Record<string, unknown>;
  requestedBy: string;
}): ApprovalRecord {
  if (params.actionType === 'auto_merge_pr') {
    throw new Error('AGENTGUARD policy forbids automatic pull request merges.');
  }
  if (!ALLOWED_ACTION_TYPES.has(params.actionType as ApprovalRecord['actionType'])) {
    throw new Error(`Unsupported privileged action type: ${params.actionType}`);
  }

  const db = getDb();
  const id = crypto.randomUUID();
  const now = new Date().toISOString();
  const actionHash = computeActionHash({
    actionType: params.actionType,
    repositoryName: params.repositoryName,
    targetRef: params.targetRef,
    payload: params.payload,
  });

  db.prepare(
    `INSERT INTO approvals (
      id, job_id, repository_name, action_type, title, target_ref,
      payload_json, action_hash, status, requested_by, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)`
  ).run(
    id,
    params.jobId,
    params.repositoryName,
    params.actionType,
    params.title,
    params.targetRef,
    JSON.stringify(params.payload),
    actionHash,
    params.requestedBy,
    now
  );

  db.prepare(
    `INSERT INTO audit_events (id, trace_id, actor, event_type, resource_type, resource_id, outcome, summary, metadata_json, created_at)
     VALUES (?, NULL, ?, 'approval.requested', 'approval', ?, 'success', ?, ?, ?)`
  ).run(
    crypto.randomUUID(),
    params.requestedBy,
    id,
    `Approval requested for ${params.actionType} on ${params.repositoryName} (${params.targetRef})`,
    JSON.stringify({ actionHash, actionType: params.actionType }),
    now
  );

  const row = db.prepare('SELECT * FROM approvals WHERE id = ?').get(id) as Record<string, unknown>;
  return mapRow(row);
}

export function decideApproval(params: {
  approvalId: string;
  decision: 'approved' | 'rejected';
  decidedBy: string;
  note: string;
}): ApprovalRecord {
  const db = getDb();
  const row = db.prepare('SELECT * FROM approvals WHERE id = ?').get(params.approvalId) as
    | Record<string, unknown>
    | undefined;
  if (!row) {
    throw new Error('Approval request not found.');
  }
  if (row.status !== 'pending') {
    throw new Error(`Approval request is already ${String(row.status)}.`);
  }

  const now = new Date().toISOString();
  db.prepare(
    'UPDATE approvals SET status = ?, decided_by = ?, decision_note = ? WHERE id = ?'
  ).run(params.decision, params.decidedBy, params.note.trim() || null, params.approvalId);

  db.prepare(
    `INSERT INTO audit_events (id, trace_id, actor, event_type, resource_type, resource_id, outcome, summary, metadata_json, created_at)
     VALUES (?, NULL, ?, ?, 'approval', ?, 'success', ?, ?, ?)`
  ).run(
    crypto.randomUUID(),
    params.decidedBy,
    params.decision === 'approved' ? 'approval.approved' : 'approval.rejected',
    params.approvalId,
    `${params.decision.toUpperCase()} privileged action "${String(row.title)}" (hash ${String(row.action_hash).slice(0, 12)})`,
    JSON.stringify({ decision: params.decision, note: params.note }),
    now
  );

  const updated = db
    .prepare('SELECT * FROM approvals WHERE id = ?')
    .get(params.approvalId) as Record<string, unknown>;
  return mapRow(updated);
}

export function verifyAndExecuteApproval(params: {
  approvalId: string;
  actor: string;
  verifyPayload?: Record<string, unknown>;
}): ApprovalRecord {
  const killSwitch = getKillSwitchState();
  if (killSwitch.active) {
    throw new Error(
      'Execution blocked: Backend Kill Switch is active. Deactivate Kill Switch before running privileged actions.'
    );
  }

  const db = getDb();
  const row = db.prepare('SELECT * FROM approvals WHERE id = ?').get(params.approvalId) as
    | Record<string, unknown>
    | undefined;
  if (!row) {
    throw new Error('Approval record not found.');
  }
  const approval = mapRow(row);
  if (approval.status !== 'approved') {
    throw new Error(`Action requires approved status (current status: ${approval.status}).`);
  }

  const payloadToCheck = params.verifyPayload ?? (JSON.parse(approval.payloadJson) as Record<string, unknown>);
  const recomputedHash = computeActionHash({
    actionType: approval.actionType,
    repositoryName: approval.repositoryName,
    targetRef: approval.targetRef,
    payload: payloadToCheck,
  });

  if (recomputedHash !== approval.actionHash) {
    const now = new Date().toISOString();
    db.prepare("UPDATE approvals SET status = 'invalidated' WHERE id = ?").run(approval.id);
    db.prepare(
      `INSERT INTO audit_events (id, trace_id, actor, event_type, resource_type, resource_id, outcome, summary, metadata_json, created_at)
       VALUES (?, NULL, ?, 'approval.hash_mismatch', 'approval', ?, 'blocked', ?, ?, ?)`
    ).run(
      crypto.randomUUID(),
      params.actor,
      approval.id,
      `Blocked execution: parameters changed after approval (expected ${approval.actionHash.slice(0, 12)}, got ${recomputedHash.slice(0, 12)}). Re-approval required.`,
      JSON.stringify({ expected: approval.actionHash, actual: recomputedHash }),
      now
    );
    throw new Error('Action parameters changed after approval. Approval invalidated; new approval required.');
  }

  const now = new Date().toISOString();
  const hasGithubToken = Boolean(process.env.GITHUB_TOKEN?.trim());
  const executionResult =
    approval.actionType === 'github_post_review' && !hasGithubToken
      ? 'Recorded approved review payload locally (GITHUB_TOKEN not configured; no external GitHub write performed).'
      : `Action ${approval.actionType} verified against SHA-256 binding ${approval.actionHash.slice(0, 12)} and recorded.`;

  db.prepare(
    "UPDATE approvals SET status = 'executed', executed_at = ?, execution_result = ? WHERE id = ?"
  ).run(now, executionResult, approval.id);

  db.prepare(
    `INSERT INTO audit_events (id, trace_id, actor, event_type, resource_type, resource_id, outcome, summary, metadata_json, created_at)
     VALUES (?, NULL, ?, 'approval.executed', 'approval', ?, 'success', ?, ?, ?)`
  ).run(
    crypto.randomUUID(),
    params.actor,
    approval.id,
    executionResult,
    JSON.stringify({ actionHash: approval.actionHash, actionType: approval.actionType }),
    now
  );

  const updated = db
    .prepare('SELECT * FROM approvals WHERE id = ?')
    .get(approval.id) as Record<string, unknown>;
  return mapRow(updated);
}
