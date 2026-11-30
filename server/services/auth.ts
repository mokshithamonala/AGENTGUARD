import crypto from 'node:crypto';
import type { Request, Response, NextFunction } from 'express';
import { getDb } from '../db/database.ts';
import type { UserProfile, UserRole } from '../../src/types/security.ts';

const EPHEMERAL_SECRET = crypto.randomBytes(32).toString('hex');

function getAppSecret(): string {
  return process.env.APP_SECRET_KEY?.trim() || EPHEMERAL_SECRET;
}

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `scrypt:${salt}:${derived}`;
}

export function verifyPassword(password: string, storedHash: string): boolean {
  const parts = storedHash.split(':');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
  const [, salt, hexHash] = parts;
  const derived = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(hexHash, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

function hashSessionToken(token: string): string {
  return crypto.createHmac('sha256', getAppSecret()).update(token).digest('hex');
}

export function ensureDefaultOrganisation(): { id: string; name: string } {
  const db = getDb();
  const existing = db
    .prepare('SELECT id, name FROM organisations ORDER BY created_at ASC LIMIT 1')
    .get() as { id: string; name: string } | undefined;
  if (existing) return existing;

  const id = 'org-agentguard-default';
  const name = 'AGENTGUARD Security Engineering';
  db.prepare('INSERT INTO organisations (id, name, created_at) VALUES (?, ?, ?)').run(
    id,
    name,
    new Date().toISOString()
  );
  return { id, name };
}

export function getBootstrapStatus(): {
  hasAdmin: boolean;
  userCount: number;
  organisationName: string;
} {
  const db = getDb();
  const org = ensureDefaultOrganisation();
  const row = db.prepare('SELECT COUNT(*) as count FROM users').get() as { count: number };
  const adminRow = db
    .prepare("SELECT COUNT(*) as count FROM users WHERE role = 'admin'")
    .get() as { count: number };
  return {
    hasAdmin: adminRow.count > 0,
    userCount: row.count,
    organisationName: org.name,
  };
}

export function registerUser(params: {
  email: string;
  name: string;
  password: string;
  organisationName?: string;
}): { user: UserProfile; token: string } {
  const db = getDb();
  const normalizedEmail = params.email.trim().toLowerCase();
  if (!normalizedEmail || !normalizedEmail.includes('@')) {
    throw new Error('A valid email address is required.');
  }
  if (!params.name.trim() || params.name.trim().length < 2) {
    throw new Error('Full name must be at least 2 characters.');
  }
  if (!params.password || params.password.length < 8) {
    throw new Error('Password must be at least 8 characters.');
  }

  const existing = db
    .prepare('SELECT id FROM users WHERE email = ?')
    .get(normalizedEmail) as { id: string } | undefined;
  if (existing) {
    throw new Error('An account with that email already exists.');
  }

  const org = ensureDefaultOrganisation();
  if (params.organisationName && params.organisationName.trim().length >= 2) {
    const count = (db.prepare('SELECT COUNT(*) as count FROM users').get() as { count: number }).count;
    if (count === 0) {
      db.prepare('UPDATE organisations SET name = ? WHERE id = ?').run(
        params.organisationName.trim(),
        org.id
      );
      org.name = params.organisationName.trim();
    }
  }

  const existingUsers = (db.prepare('SELECT COUNT(*) as count FROM users').get() as { count: number }).count;
  const role: UserRole = existingUsers === 0 ? 'admin' : 'security_engineer';

  const userId = crypto.randomUUID();
  const now = new Date().toISOString();
  const passwordHash = hashPassword(params.password);

  db.prepare(
    'INSERT INTO users (id, email, name, password_hash, role, organisation_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)'
  ).run(userId, normalizedEmail, params.name.trim(), passwordHash, role, org.id, now);

  const token = createSession(userId);
  return {
    user: {
      id: userId,
      email: normalizedEmail,
      name: params.name.trim(),
      role,
      organisationId: org.id,
      organisationName: org.name,
      createdAt: now,
    },
    token,
  };
}

export function authenticateUser(email: string, password: string): { user: UserProfile; token: string } {
  const db = getDb();
  const normalizedEmail = email.trim().toLowerCase();
  const row = db
    .prepare(
      `SELECT u.id, u.email, u.name, u.password_hash, u.role, u.organisation_id, u.created_at, o.name as org_name
       FROM users u
       JOIN organisations o ON o.id = u.organisation_id
       WHERE u.email = ?`
    )
    .get(normalizedEmail) as
    | {
        id: string;
        email: string;
        name: string;
        password_hash: string;
        role: UserRole;
        organisation_id: string;
        created_at: string;
        org_name: string;
      }
    | undefined;

  if (!row || !verifyPassword(password, row.password_hash)) {
    throw new Error('Invalid email or password.');
  }

  const token = createSession(row.id);
  return {
    user: {
      id: row.id,
      email: row.email,
      name: row.name,
      role: row.role,
      organisationId: row.organisation_id,
      organisationName: row.org_name,
      createdAt: row.created_at,
    },
    token,
  };
}

export function createSession(userId: string): string {
  const db = getDb();
  const rawToken = crypto.randomBytes(32).toString('base64url');
  const tokenHash = hashSessionToken(rawToken);
  const now = new Date();
  const expires = new Date(now.getTime() + 1000 * 60 * 60 * 24 * 7); // 7 days
  db.prepare(
    'INSERT INTO sessions (token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)'
  ).run(tokenHash, userId, expires.toISOString(), now.toISOString());
  return rawToken;
}

export function revokeSession(rawToken: string): void {
  const db = getDb();
  const tokenHash = hashSessionToken(rawToken);
  db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(tokenHash);
}

export function resolveSessionUser(rawToken: string | undefined): UserProfile | null {
  if (!rawToken) return null;
  const db = getDb();
  const tokenHash = hashSessionToken(rawToken);
  const row = db
    .prepare(
      `SELECT u.id, u.email, u.name, u.role, u.organisation_id, u.created_at, o.name as org_name, s.expires_at
       FROM sessions s
       JOIN users u ON u.id = s.user_id
       JOIN organisations o ON o.id = u.organisation_id
       WHERE s.token_hash = ?`
    )
    .get(tokenHash) as
    | {
        id: string;
        email: string;
        name: string;
        role: UserRole;
        organisation_id: string;
        created_at: string;
        org_name: string;
        expires_at: string;
      }
    | undefined;

  if (!row) return null;
  if (new Date(row.expires_at).getTime() < Date.now()) {
    db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(tokenHash);
    return null;
  }

  return {
    id: row.id,
    email: row.email,
    name: row.name,
    role: row.role,
    organisationId: row.organisation_id,
    organisationName: row.org_name,
    createdAt: row.created_at,
  };
}

export function listOrganisationMembers(organisationId: string): UserProfile[] {
  const db = getDb();
  const rows = db
    .prepare(
      `SELECT u.id, u.email, u.name, u.role, u.organisation_id, u.created_at, o.name as org_name
       FROM users u
       JOIN organisations o ON o.id = u.organisation_id
       WHERE u.organisation_id = ?
       ORDER BY u.created_at ASC`
    )
    .all(organisationId) as Array<{
    id: string;
    email: string;
    name: string;
    role: UserRole;
    organisation_id: string;
    created_at: string;
    org_name: string;
  }>;

  return rows.map((r) => ({
    id: r.id,
    email: r.email,
    name: r.name,
    role: r.role,
    organisationId: r.organisation_id,
    organisationName: r.org_name,
    createdAt: r.created_at,
  }));
}

export interface AuthenticatedRequest extends Request {
  user?: UserProfile;
  authToken?: string;
}

export function extractBearerToken(req: Request): string | undefined {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) return undefined;
  return header.slice(7).trim();
}

export function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  const token = extractBearerToken(req);
  const user = resolveSessionUser(token);
  if (!user) {
    res.status(401).json({ error: 'Authentication required. Please sign in.' });
    return;
  }
  req.user = user;
  req.authToken = token;
  next();
}

export function requireRole(roles: UserRole[]) {
  return (req: AuthenticatedRequest, res: Response, next: NextFunction): void => {
    if (!req.user) {
      res.status(401).json({ error: 'Authentication required.' });
      return;
    }
    if (!roles.includes(req.user.role)) {
      res.status(403).json({ error: 'Insufficient permissions for this security action.' });
      return;
    }
    next();
  };
}
