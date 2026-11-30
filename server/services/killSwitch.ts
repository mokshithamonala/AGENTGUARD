import crypto from 'node:crypto';
import { getDb } from '../db/database.ts';
import type { KillSwitchState } from '../../src/types/security.ts';

const activeControllers = new Map<string, AbortController>();

export function registerJobController(jobId: string): AbortController {
  const controller = new AbortController();
  activeControllers.set(jobId, controller);
  return controller;
}

export function unregisterJobController(jobId: string): void {
  activeControllers.delete(jobId);
}

export function cancelJobById(jobId: string, reason = 'Cancelled by operator'): boolean {
  const controller = activeControllers.get(jobId);
  if (controller) {
    controller.abort(reason);
    activeControllers.delete(jobId);
    return true;
  }
  return false;
}

export function getActiveJobCount(): number {
  return activeControllers.size;
}

export function getKillSwitchState(): KillSwitchState {
  const db = getDb();
  const row = db
    .prepare("SELECT value_json, updated_at FROM system_state WHERE key = 'kill_switch'")
    .get() as { value_json: string; updated_at: string } | undefined;

  if (!row) {
    const initial: KillSwitchState = {
      active: process.env.AGENTGUARD_ENABLED === 'false',
      reason: process.env.AGENTGUARD_ENABLED === 'false' ? 'Disabled by AGENTGUARD_ENABLED=false' : null,
      activatedBy: process.env.AGENTGUARD_ENABLED === 'false' ? 'environment' : null,
      updatedAt: new Date().toISOString(),
      activeJobsCancelled: 0,
    };
    db.prepare(
      "INSERT OR REPLACE INTO system_state (key, value_json, updated_at) VALUES ('kill_switch', ?, ?)"
    ).run(JSON.stringify(initial), initial.updatedAt);
    return initial;
  }

  return JSON.parse(row.value_json) as KillSwitchState;
}

export function setKillSwitchState(params: {
  active: boolean;
  reason: string;
  actor: string;
}): KillSwitchState {
  const db = getDb();
  const now = new Date().toISOString();
  let cancelledCount = 0;

  if (params.active) {
    for (const [jobId, controller] of activeControllers.entries()) {
      controller.abort('Kill switch activated');
      activeControllers.delete(jobId);
      db.prepare(
        "UPDATE review_jobs SET status = 'cancelled', completed_at = ? WHERE id = ? AND status IN ('queued', 'running')"
      ).run(now, jobId);
      cancelledCount += 1;
    }
  }

  const nextState: KillSwitchState = {
    active: params.active,
    reason: params.reason.trim() || (params.active ? 'Emergency autonomous halt' : 'Resumed by operator'),
    activatedBy: params.actor,
    updatedAt: now,
    activeJobsCancelled: cancelledCount,
  };

  db.prepare(
    "INSERT OR REPLACE INTO system_state (key, value_json, updated_at) VALUES ('kill_switch', ?, ?)"
  ).run(JSON.stringify(nextState), now);

  db.prepare(
    `INSERT INTO audit_events (id, trace_id, actor, event_type, resource_type, resource_id, outcome, summary, metadata_json, created_at)
     VALUES (?, NULL, ?, ?, 'system', 'kill_switch', 'success', ?, ?, ?)`
  ).run(
    crypto.randomUUID(),
    params.actor,
    params.active ? 'kill_switch.activated' : 'kill_switch.deactivated',
    params.active
      ? `Kill switch ACTIVATED (${cancelledCount} active jobs cancelled): ${nextState.reason}`
      : `Kill switch DEACTIVATED — autonomous operations resumed: ${nextState.reason}`,
    JSON.stringify({ active: params.active, cancelledCount, reason: nextState.reason }),
    now
  );

  return nextState;
}
