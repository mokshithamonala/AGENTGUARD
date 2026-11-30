import crypto from 'node:crypto';
import { getDb } from '../db/database.ts';

export function verifyGithubWebhookSignature(params: {
  rawBody: Buffer | string;
  signatureHeader: string | undefined;
  secret?: string;
}): { valid: boolean; reason: string } {
  const secret = params.secret ?? process.env.GITHUB_WEBHOOK_SECRET?.trim();
  if (!secret) {
    return {
      valid: false,
      reason: 'GITHUB_WEBHOOK_SECRET is not configured on the server.',
    };
  }
  if (!params.signatureHeader || !params.signatureHeader.startsWith('sha256=')) {
    return {
      valid: false,
      reason: 'Missing or malformed X-Hub-Signature-256 header.',
    };
  }

  const expectedHex = crypto
    .createHmac('sha256', secret)
    .update(params.rawBody)
    .digest('hex');
  const providedHex = params.signatureHeader.slice('sha256='.length);

  if (expectedHex.length !== providedHex.length) {
    return { valid: false, reason: 'Webhook HMAC signature mismatch.' };
  }

  const valid = crypto.timingSafeEqual(
    Buffer.from(expectedHex, 'hex'),
    Buffer.from(providedHex, 'hex')
  );
  return {
    valid,
    reason: valid ? 'Valid HMAC-SHA256 signature.' : 'Webhook HMAC signature mismatch.',
  };
}

export function checkAndRecordWebhookDelivery(params: {
  deliveryId: string;
  eventType: string;
  repositoryName: string;
  prNumber: number | null;
}): { duplicate: boolean } {
  const db = getDb();
  const existing = db
    .prepare('SELECT delivery_id FROM webhook_deliveries WHERE delivery_id = ?')
    .get(params.deliveryId) as { delivery_id: string } | undefined;

  if (existing) {
    return { duplicate: true };
  }

  db.prepare(
    'INSERT INTO webhook_deliveries (delivery_id, event_type, repository_name, pr_number, received_at) VALUES (?, ?, ?, ?, ?)'
  ).run(
    params.deliveryId,
    params.eventType,
    params.repositoryName,
    params.prNumber,
    new Date().toISOString()
  );

  return { duplicate: false };
}

export async function fetchGithubPullRequestDiff(params: {
  repositoryFullName: string;
  prNumber: number;
}): Promise<{ ok: boolean; diffText: string; note: string }> {
  const token = process.env.GITHUB_TOKEN?.trim();
  if (!token) {
    return {
      ok: false,
      diffText: '',
      note: 'GITHUB_TOKEN not configured; using webhook payload diff/context.',
    };
  }

  if (!/^[a-zA-Z0-9_.-]+\/[a-zA-Z0-9_.-]+$/.test(params.repositoryFullName)) {
    return { ok: false, diffText: '', note: 'Invalid GitHub repository slug.' };
  }

  const url = `https://api.github.com/repos/${params.repositoryFullName}/pulls/${params.prNumber}`;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort('GitHub API timeout'), 5000);

  try {
    const res = await fetch(url, {
      headers: {
        Authorization: `Bearer ${token}`,
        Accept: 'application/vnd.github.v3.diff',
        'User-Agent': 'AGENTGUARD-Security-Platform',
      },
      signal: controller.signal,
    });
    if (!res.ok) {
      return { ok: false, diffText: '', note: `GitHub API returned HTTP ${res.status}.` };
    }
    const diffText = await res.text();
    return { ok: true, diffText, note: `Fetched PR #${params.prNumber} diff from GitHub API.` };
  } catch (err) {
    return {
      ok: false,
      diffText: '',
      note: `GitHub API unreachable (${err instanceof Error ? err.message : 'network error'}).`,
    };
  } finally {
    clearTimeout(timer);
  }
}
